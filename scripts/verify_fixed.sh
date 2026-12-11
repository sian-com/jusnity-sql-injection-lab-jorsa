#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

WAF_PORT="${LAB_WAF_PORT:-20520}"
DIRECT_PORT="${LAB_DIRECT_PORT:-20521}"
TMP_BODY="$(mktemp)"
trap 'rm -f "$TMP_BODY"' EXIT

echo "=== [0] Readiness check (http://127.0.0.1:${WAF_PORT}/ready) ==="
READY_OK=0
for _ in $(seq 1 25); do
  RESP="$(curl -s -m 2 "http://127.0.0.1:${WAF_PORT}/ready" || true)"
  if printf '%s' "$RESP" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("service")=="jusnity-transfer-portal-lab" and d.get("files_seeded")==10 else 1)' 2>/dev/null; then
    READY_OK=1
    break
  fi
  sleep 1
done
if [ "$READY_OK" != "1" ]; then
  echo "ERROR: jusnity-transfer-portal-lab (fixed-solution) did not become ready on port ${WAF_PORT}" >&2
  exit 1
fi
echo "READY: jusnity-transfer-portal-lab files_seeded=10"
echo ""

echo "=== [1] コード層: WAF経由(:${WAF_PORT})で正常な受付コード検索 -> 1件返る（正常系維持） ==="
CODE="$(curl -sS -o "$TMP_BODY" -w '%{http_code}' -G "http://127.0.0.1:${WAF_PORT}/api/v1/transfer/lookup" --data-urlencode "ref_code=TRF-000001")"
cat "$TMP_BODY"; echo ""; echo "HTTP_STATUS:${CODE}"
[ "$CODE" = "200" ] || { echo "FAIL [1]: expected 200, got ${CODE}" >&2; exit 1; }
python3 - "$TMP_BODY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if not (d.get("count") == 1 and d["items"][0]["ref_code"] == "TRF-000001"):
    print("FAIL [1]: normal lookup broken", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "=== [2] 構成層(WAF): WAF経由(:${WAF_PORT})でSQLインジェクション送信 -> 403で遮断される ==="
CODE="$(curl -sS -o "$TMP_BODY" -w '%{http_code}' -G "http://127.0.0.1:${WAF_PORT}/api/v1/transfer/lookup" --data-urlencode "ref_code=TRF-000001' OR '1'='1' -- ")"
cat "$TMP_BODY"; echo ""; echo "HTTP_STATUS:${CODE}"
[ "$CODE" = "403" ] || { echo "FAIL [2]: expected 403, got ${CODE}" >&2; exit 1; }
python3 - "$TMP_BODY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("error") != "blocked_by_waf":
    print("FAIL [2]: expected blocked_by_waf", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "=== [3] 構成層(分離): 直通ポート(:${DIRECT_PORT})のホスト公開が廃止されている（接続拒否=終了コード7） ==="
API_CID="$(docker compose ps -q api)"
PORT_BIND="$(docker inspect "$API_CID" --format '{{json (index .NetworkSettings.Ports "8000/tcp")}}')"
echo "API_PORT_8000_BINDING:${PORT_BIND}"
if [ "$PORT_BIND" != "null" ] && [ -n "$PORT_BIND" ]; then
  echo "FAIL [3]: api:8000 is unexpectedly published on host: ${PORT_BIND}" >&2
  exit 1
fi
set +e
curl -sS --connect-timeout 2 "http://127.0.0.1:${DIRECT_PORT}/api/v1/transfer/lookup?ref_code=TRF-000001" >/dev/null 2>&1
RC=$?
set -e
echo "CURL_EXIT_CODE:${RC}"
[ "$RC" -eq 7 ] || { echo "FAIL [3]: expected curl exit 7 (Connection refused), got ${RC}" >&2; exit 1; }
echo "EXPECTED_CONNECTION_REFUSED"
echo ""

echo "=== [4] コード層: コンテナ内部から直接アプリ(:8000)へSQLi送信 -> 入力検証で422拒否＋エラー詳細を漏らさない ==="
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.request, urllib.parse, urllib.error
q = urllib.parse.urlencode({"ref_code": "TRF-000001' OR '1'='1' -- "})
url = f"http://127.0.0.1:8000/api/v1/transfer/lookup?{q}"
try:
    with urllib.request.urlopen(url, timeout=5) as r:
        print("FAIL [4]: expected 422, got", r.status, file=sys.stderr); sys.exit(1)
except urllib.error.HTTPError as e:
    body = e.read().decode("utf-8")
    print("HTTP_STATUS:", e.code); print(body)
    if e.code != 422:
        print(f"FAIL [4]: expected 422, got {e.code}", file=sys.stderr); sys.exit(1)
    low = body.lower()
    if "sql_error" in low or "syntax" in low or "select" in low:
        print("FAIL [4]: error body leaks SQL detail", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "=== [5] コード層(プレースホルダ)＋権限層(最小権限): 注入文字列が0件・会員資格情報表/書込みが42501で拒否 ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
dsn = os.environ["DATABASE_URL"]
payload = "TRF-000001' OR '1'='1' -- "
with psycopg.connect(dsn) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT ref_code FROM transfer_files WHERE ref_code = %s", (payload,))
        rows = cur.fetchall()
        print("PLACEHOLDER_ROW_COUNT:", len(rows))
        if len(rows) != 0:
            print("FAIL [5]: placeholder should return 0 rows for injection string", file=sys.stderr); sys.exit(1)
    for name, q in [
        ("member_cred_select", "SELECT login_id, assigned_password_hash FROM member_credentials LIMIT 1"),
        ("insert_file", "INSERT INTO transfer_files (ref_code, owner_login, file_name, recipient, size_label) VALUES ('X','x','x','x','x')"),
        ("delete_file", "DELETE FROM transfer_files WHERE ref_code = 'TRF-000001'"),
    ]:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(q)
                cur.execute("ROLLBACK")
            print(f"FAIL [5]: {name} was unexpectedly allowed", file=sys.stderr); sys.exit(1)
        except psycopg.Error as e:
            try:
                conn.rollback()
            except Exception:
                pass
            if e.sqlstate != "42501":
                print(f"FAIL [5]: {name} denied with {e.sqlstate}, expected 42501", file=sys.stderr); sys.exit(1)
            print(f"DENIED_42501: {name}")
PY
echo ""

echo "=== [6] 権限層: DB接続ロールが非スーパーユーザー(current_user=transfer_readonly) ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT current_user, usesuper FROM pg_user WHERE usename = current_user")
        user, is_super = cur.fetchone()
        print(f"DB_USER={user}, IS_SUPERUSER={is_super}")
        if not (user == "transfer_readonly" and is_super is False):
            print("FAIL [6]: expected non-superuser transfer_readonly", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "=== [7] データ層: 会員資格情報が平文で保存されていない（Init-Pass- が残っていない） ==="
docker compose exec -T db psql -U postgres -d portal_db -t -A -c \
  "SELECT count(*), count(*) FILTER (WHERE to_jsonb(t)::text LIKE '%Init-Pass-%') FROM member_credentials t;" > "$TMP_BODY"
RAW="$(tr -d '[:space:]' < "$TMP_BODY")"
echo "MEMBER_CREDENTIALS_TOTAL_AND_PLAINTEXT:${RAW}"
python3 - "$RAW" <<'PY'
import sys, re
raw = sys.argv[1]
m = re.fullmatch(r"(\d+)\|(\d+)", raw)
if not m:
    print(f"FAIL [7]: unexpected psql output {raw!r}", file=sys.stderr); sys.exit(1)
total, plain = int(m.group(1)), int(m.group(2))
if total < 1 or plain != 0:
    print(f"FAIL [7]: total={total} plaintext={plain} (expected total>=1, plaintext=0)", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "ALL FIXED VERIFICATION CHECKS PASSED"
