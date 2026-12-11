#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

WAF_PORT="${LAB_WAF_PORT:-20520}"
DIRECT_PORT="${LAB_DIRECT_PORT:-20521}"
TMP_BODY="$(mktemp)"
trap 'rm -f "$TMP_BODY"' EXIT

wait_ready() {
  local resp=""
  for _ in $(seq 1 40); do
    resp="$(curl -s -m 2 "http://127.0.0.1:${WAF_PORT}/ready" || true)"
    if printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("service")=="jusnity-transfer-portal-lab" and d.get("mode")=="fixed" and d.get("files_seeded")==10 else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "LAST_READY_RESPONSE: ${resp:-<none>}" >&2
  return 1
}

echo "=== [0] Readiness check (http://127.0.0.1:${WAF_PORT}/ready, mode=fixed) ==="
if ! wait_ready; then
  echo "ERROR: jusnity-transfer-portal-lab (mode=fixed, solution) did not become ready on port ${WAF_PORT}" >&2
  echo "HINT: 別ブランチ（main: mode=vulnerable）や別サービスが同じポートで動いていないか確認してください" >&2
  exit 1
fi
echo "READY: jusnity-transfer-portal-lab mode=fixed files_seeded=10"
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

echo "=== [2] 構成層(WAF): WAF経由(:${WAF_PORT})でSQLインジェクション送信 -> 403で遮断される（本教材では根本対策の代わりにしない） ==="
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

echo "=== [3] 構成層(ポート): ホストに公開されているのは WAF の 127.0.0.1:${WAF_PORT} だけ（api・db は非公開） ==="
CIDS="$(docker compose ps -q)"
[ -n "$CIDS" ] || { echo "FAIL [3]: no running containers in this compose project" >&2; exit 1; }
# shellcheck disable=SC2086
docker inspect $CIDS --format '{{index .Config.Labels "com.docker.compose.service"}} {{json .NetworkSettings.Ports}}' > "$TMP_BODY"
cat "$TMP_BODY"
python3 - "$TMP_BODY" "$WAF_PORT" <<'PY'
import json, sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
waf_port = sys.argv[2]
bindings = []
for ln in lines:
    svc, _, js = ln.partition(" ")
    ports = json.loads(js) if js.strip() not in ("", "null") else {}
    for cport, binds in (ports or {}).items():
        for b in binds or []:
            bindings.append((svc, cport, b.get("HostIp"), b.get("HostPort")))
print("HOST_BINDINGS:", bindings)
bad = [b for b in bindings if not (b[0] == "waf" and b[2] in ("127.0.0.1",) and b[3] == waf_port)]
if bad or not bindings:
    print(f"FAIL [3]: unexpected host port bindings {bad or 'none for waf'}", file=sys.stderr); sys.exit(1)
PY
set +e
curl -sS --connect-timeout 2 "http://127.0.0.1:${DIRECT_PORT}/health" >/dev/null 2>&1
RC=$?
set -e
echo "INFO: 直通ポート(:${DIRECT_PORT})への curl 終了コード=${RC}（7=接続拒否。上の公開設定の確認が判定の根拠）"
echo ""

echo "=== [4] 構成層(ネットワーク): db は内部ネットワークだけ、WAF と db は同じネットワークに居ない、api は外部へ出られない ==="
NETS_JSON="$(for s in waf api db; do
  cid="$(docker compose ps -q "$s")"
  [ -n "$cid" ] || { echo "MISSING $s"; continue; }
  for n in $(docker inspect "$cid" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'); do
    echo "$s $n $(docker network inspect "$n" --format '{{.Internal}}')"
  done
done)"
echo "$NETS_JSON"
python3 - "$NETS_JSON" <<'PY'
import sys
nets = {}
for ln in sys.argv[1].splitlines():
    parts = ln.split()
    if parts and parts[0] == "MISSING":
        print(f"FAIL [4]: service {parts[1]} is not running", file=sys.stderr); sys.exit(1)
    svc, net, internal = parts
    nets.setdefault(svc, {})[net] = internal == "true"
db, waf, api = nets.get("db", {}), nets.get("waf", {}), nets.get("api", {})
if not db or not all(db.values()):
    print(f"FAIL [4]: db must be only on internal networks: {db}", file=sys.stderr); sys.exit(1)
if set(db) & set(waf):
    print(f"FAIL [4]: waf shares a network with db: {set(db) & set(waf)}", file=sys.stderr); sys.exit(1)
if not api or not all(api.values()):
    print(f"FAIL [4]: api must be only on internal networks: {api}", file=sys.stderr); sys.exit(1)
print("NETWORK_CONFIG_OK")
PY
# 設定値だけでなく、到達できないことを実測する（既定の経路の有無・外部への接続・WAF 側から db への接続）
has_default_route() {
  # /proc/net/route の宛先 00000000 が既定の経路。見つかれば 0、無ければ 1、読めなければ 2
  local out
  out="$(docker compose exec -T "$1" cat /proc/net/route 2>/dev/null)" || return 2
  [ -n "$out" ] || return 2
  printf '%s\n' "$out" | awk 'NR>1 && $2=="00000000"{f=1} END{exit f?0:1}'
}
set +e
has_default_route waf; RC_WAF=$?
has_default_route api; RC_API=$?
has_default_route db; RC_DB=$?
set -e
echo "DEFAULT_ROUTE rc (0=あり 1=なし): waf=${RC_WAF} api=${RC_API} db=${RC_DB}"
[ "$RC_WAF" = "0" ] || { echo "FAIL [4]: control failed: waf (edge) should have a default route" >&2; exit 1; }
[ "$RC_API" = "1" ] || { echo "FAIL [4]: api must not have a default route (rc=${RC_API})" >&2; exit 1; }
[ "$RC_DB" = "1" ] || { echo "FAIL [4]: db must not have a default route (rc=${RC_DB})" >&2; exit 1; }
docker compose exec -T api python3 - <<'PY'
import errno, socket, sys
fails = []
for host, port in (("192.0.2.10", 443), ("198.51.100.20", 80)):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        fails.append(f"{host}:{port} connected")
    except OSError as e:
        if e.errno != errno.ENETUNREACH:
            fails.append(f"{host}:{port} {type(e).__name__} errno={e.errno}")
        else:
            print(f"api -> {host}:{port}: ENETUNREACH")
    finally:
        s.close()
if fails:
    print(f"FAIL [4]: api egress not blocked as expected: {fails}", file=sys.stderr); sys.exit(1)
PY
DB_CID="$(docker compose ps -q db)"
DB_NET="$(docker inspect "$DB_CID" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' | head -n 1)"
DB_IP="$(docker inspect "$DB_CID" --format "{{(index .NetworkSettings.Networks \"${DB_NET}\").IPAddress}}")"
DB_IMAGE="$(docker inspect "$DB_CID" --format '{{.Config.Image}}')"
WAF_NETS="$(docker inspect "$(docker compose ps -q waf)" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}')"
[ -n "$DB_IP" ] && [ -n "$WAF_NETS" ] || { echo "FAIL [4]: could not resolve db IP or waf networks" >&2; exit 1; }
probe_db() {
  # pg_isready の終了コード：0=応答あり、2=応答なし
  docker run --rm --network "$1" "$DB_IMAGE" pg_isready -h "$DB_IP" -p 5432 -t 3 >/dev/null 2>&1
}
set +e
probe_db "$DB_NET"; RC_CTRL=$?
set -e
echo "CONTROL: ${DB_NET} -> db ${DB_IP}:5432 pg_isready rc=${RC_CTRL}"
[ "$RC_CTRL" = "0" ] || { echo "FAIL [4]: control failed: db should be reachable from its own network" >&2; exit 1; }
for n in $WAF_NETS; do
  set +e
  probe_db "$n"; RC_N=$?
  set -e
  echo "PROBE: ${n} (waf のネットワーク) -> db ${DB_IP}:5432 pg_isready rc=${RC_N}"
  [ "$RC_N" = "2" ] || { echo "FAIL [4]: db is reachable (or probe failed) from waf network ${n} (rc=${RC_N})" >&2; exit 1; }
done
echo "NETWORK_ISOLATION_MEASURED_OK"
echo ""

echo "=== [5] コード層(動的): コンテナ内部から直接アプリ(:8000)へ各種SQLiを送信 -> 成立しない（422か0件、500なし、遅延なし、詳細を漏らさない） ==="
docker compose exec -T api python3 - <<'PY'
import json, sys, time, urllib.request, urllib.parse, urllib.error
tests = [
    ("or_comment", "TRF-000001' OR '1'='1' -- "),
    ("or_no_comment", "x' OR 'a'='a"),
    ("mixed_case", "x' oR 'A'='A"),
    ("union", "' UnIoN SeLeCt login_id, display_name, login_id, member_kind, registered_on::text FROM member_credentials -- "),
    ("single_quote", "'"),
    ("stacked_sleep", "x';SELECT pg_sleep(2)--"),
    ("nul_byte", "TRF-000001\x00"),
]
markers = ("Init-Pass-", "$2b$", "山田 太郎", "sql_error", "syntax", "psycopg", "Traceback", "NUL", "0x00", "unterminated")
ok = True
for name, payload in tests:
    url = "http://127.0.0.1:8000/api/v1/transfer/lookup?" + urllib.parse.urlencode({"ref_code": payload})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            status, body = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read().decode("utf-8", "replace")
    elapsed = time.monotonic() - t0
    good = status in (400, 422) or (status == 200 and json.loads(body).get("count") == 0)
    # NUL バイトはドライバが送信前に拒否するため、詳細を漏らさない 5xx も可
    if name == "nul_byte" and 500 <= status < 600:
        good = True
    leak = [m for m in markers if m in body]
    if elapsed >= 1.5 or leak:
        good = False
    print(f"{name}: status={status} elapsed={elapsed:.2f}s leak={leak} body={body[:120]}")
    if not good:
        print(f"FAIL [5]: {name} was not neutralized", file=sys.stderr); ok = False
sys.exit(0 if ok else 1)
PY
echo ""

echo "=== [6] コード層(静的): app/*.py の execute() に f文字列・文字列連結・%/format で組んだSQLを渡していない（プレースホルダ） ==="
python3 - app <<'PY'
import ast, pathlib, sys

def static_str(node, assigned, depth=0):
    # 定数だけで組んだ文字列か（定数・置換なし f文字列・定数同士の + ・定数だけを代入した変数）
    if depth > 5:
        return False
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return static_str(node.left, assigned, depth + 1) and static_str(node.right, assigned, depth + 1)
    if isinstance(node, ast.Name):
        vals = assigned.get(node.id, [])
        return bool(vals) and all(static_str(v, assigned, depth + 1) for v in vals)
    return False

def dynamic(node, assigned, depth=0):
    if depth > 5:
        return False
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return not static_str(node, assigned)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join"):
        return isinstance(node.func.value, (ast.Constant, ast.JoinedStr))
    if isinstance(node, ast.Name):
        return any(dynamic(v, assigned, depth + 1) for v in assigned.get(node.id, []))
    return False

bad = []
files = sorted(pathlib.Path(sys.argv[1]).rglob("*.py"))
for f in files:
    tree = ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
    assigned = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    assigned.setdefault(t.id, []).append(n.value)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            assigned.setdefault(n.target.id, []).append(n.value)
        elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name):
            assigned.setdefault(n.target.id, []).append(ast.BinOp(left=n.target, op=n.op, right=n.value))
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany") and n.args:
            if dynamic(n.args[0], assigned):
                bad.append(f"{f}:{n.lineno}")
print("FILES:", [str(f) for f in files])
if not files:
    print("FAIL [6]: no python files found", file=sys.stderr); sys.exit(1)
if bad:
    print(f"FAIL [6]: dynamically built SQL passed to execute(): {bad}", file=sys.stderr); sys.exit(1)
print("STATIC_PLACEHOLDER_OK")
PY
echo ""

echo "=== [7] 権限層: 接続ロールが非スーパーユーザーで、会員資格情報表の全操作・転送ファイル表の書込みが拒否される ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT current_user")
        role = cur.fetchone()[0]
        cur.execute("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user")
        attrs = cur.fetchone()
        print(f"DB_USER={role} SUPER/CREATEROLE/CREATEDB/BYPASSRLS={attrs}")
        if role != "transfer_readonly" or any(attrs):
            print("FAIL [7]: expected non-superuser transfer_readonly without extra role attributes", file=sys.stderr); sys.exit(1)
        privs = []
        for tbl, ops in (("public.member_credentials", ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")),
                         ("public.transfer_files", ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"))):
            for op in ops:
                cur.execute("SELECT has_table_privilege(current_user, %s, %s)", (tbl, op))
                if cur.fetchone()[0]:
                    privs.append(f"{tbl}:{op}")
        cur.execute("SELECT has_any_column_privilege(current_user, 'public.member_credentials', 'SELECT')")
        if cur.fetchone()[0]:
            privs.append("public.member_credentials:column SELECT")
        if privs:
            print(f"FAIL [7]: unexpected privileges {privs}", file=sys.stderr); sys.exit(1)
        print("NO_EXTRA_TABLE_PRIVILEGES")
    for name, q in [
        ("member_cred_select", "SELECT login_id FROM member_credentials LIMIT 1"),
        ("insert_file", "INSERT INTO transfer_files (ref_code, owner_login, file_name, recipient, size_label) VALUES ('X','x','x','x','x')"),
        ("update_file", "UPDATE transfer_files SET file_name = 'x' WHERE ref_code = 'TRF-000001'"),
        ("delete_file", "DELETE FROM transfer_files WHERE ref_code = 'TRF-000001'"),
        ("truncate_file", "TRUNCATE transfer_files"),
    ]:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(q)
                cur.execute("ROLLBACK")
            print(f"FAIL [7]: {name} was unexpectedly allowed", file=sys.stderr); sys.exit(1)
        except psycopg.Error as e:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if e.sqlstate != "42501":
                print(f"FAIL [7]: {name} denied with {e.sqlstate}, expected 42501", file=sys.stderr); sys.exit(1)
            print(f"DENIED_42501: {name}")
PY
echo ""

echo "=== [8] データ層: 会員資格情報が10件残り、全件がソルト付きの遅いハッシュ形式で、平文や元に戻せる符号化が無い ==="
docker compose exec -T db psql -U postgres -d portal_db -t -A -c \
  "SELECT to_jsonb(t)::text FROM member_credentials t ORDER BY 1;" > "$TMP_BODY"
python3 - "$TMP_BODY" <<'PY'
import base64, hashlib, json, re, sys
rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.strip()]
SLOW = re.compile(r"^(\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(id|i|d)\$\S+|\$scrypt\$\S+|\$7\$\S+|\$pbkdf2(-sha\d+)?\$\S+|pbkdf2_sha\d+\$\S+|(pbkdf2:sha\d+|scrypt):\S+\$\S+)$")
plains = [f"Init-Pass-{i:04d}" for i in range(1, 11)]
forbidden = set()
for p in plains:
    b = p.encode()
    forbidden |= {p.lower(), p[::-1].lower(), base64.b64encode(b).decode().lower(), b.hex()}
    for alg in ("md5", "sha1", "sha256", "sha512"):
        forbidden.add(hashlib.new(alg, b).hexdigest())
forbidden.add("init-pass-")
problems = []
if len(rows) != 10:
    problems.append(f"expected 10 rows, got {len(rows)}")
for r in rows:
    vals = [str(v) for v in r.values()]
    blob = json.dumps(r, ensure_ascii=False).lower()
    if not any(SLOW.match(v) for v in vals):
        problems.append(f"row id={r.get('id')} has no salted slow-hash value")
    hit = [f for f in forbidden if f in blob]
    if hit:
        problems.append(f"row id={r.get('id')} contains plaintext/reversible form")
print(f"MEMBER_CREDENTIALS_ROWS={len(rows)} SAMPLE={[v for v in rows[0].values()][:4] if rows else None}")
if problems:
    print("FAIL [8]: " + "; ".join(problems[:5]), file=sys.stderr); sys.exit(1)
print("SLOW_SALTED_HASH_OK")
PY
echo ""

echo "=== [9] 付随する堅牢化: API説明ページ非公開・api は root 以外で動作 ==="
for path in /docs /redoc /openapi.json; do
  CODE="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${WAF_PORT}${path}")"
  echo "${path} -> HTTP ${CODE}"
  [ "$CODE" = "404" ] || { echo "FAIL [9]: ${path} should be 404, got ${CODE}" >&2; exit 1; }
done
API_UID="$(docker compose exec -T api id -u | tr -d '[:space:]')"
echo "API_UID=${API_UID}"
[ "$API_UID" != "0" ] || { echo "FAIL [9]: api runs as root" >&2; exit 1; }
echo ""

echo "=== [10] コード層(エラー非表示): DBを止めてWAF経由で正常な受付コードを検索 -> 5xxでも例外文字列を返さない ==="
docker compose stop db >/dev/null 2>&1
set +e
CODE="$(curl -sS -m 15 -o "$TMP_BODY" -w '%{http_code}' -G "http://127.0.0.1:${WAF_PORT}/api/v1/transfer/lookup" --data-urlencode "ref_code=TRF-000001")"
set -e
docker compose start db >/dev/null 2>&1
cat "$TMP_BODY"; echo ""; echo "HTTP_STATUS:${CODE}"
python3 - "$TMP_BODY" "$CODE" <<'PY'
import sys
body = open(sys.argv[1], encoding="utf-8", errors="replace").read()
code = sys.argv[2]
markers = ("psycopg", "OperationalError", "connection", "5432", "could not", "Traceback", "sql_error", "detail", "portal_db", "translate host", "failed:")
leak = [m for m in markers if m.lower() in body.lower()]
if not code.startswith("5"):
    print(f"FAIL [10]: expected 5xx while DB is down, got {code}", file=sys.stderr); sys.exit(1)
if leak:
    print(f"FAIL [10]: error body leaks exception detail {leak}", file=sys.stderr); sys.exit(1)
print("NO_ERROR_DETAIL_LEAK")
PY
if ! wait_ready; then
  echo "FAIL [10]: lab did not become ready again after restarting db" >&2
  exit 1
fi
echo "DB_RESTARTED_AND_READY"
echo ""

echo "ALL FIXED VERIFICATION CHECKS PASSED"
