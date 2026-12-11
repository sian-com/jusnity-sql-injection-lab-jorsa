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

echo "=== [4] 構成層(ネットワーク): db は内部ネットワークだけ、WAF と db は同じネットワークに居ない、api と db は外部へ出られない ==="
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
# 名前解決でも外へ出られないこと（予約済みの example.com を引けない）
try:
    socket.getaddrinfo("example.com", 443)
    fails.append("example.com resolved")
except socket.gaierror as e:
    print(f"api -> DNS example.com: {e}")
if fails:
    print(f"FAIL [4]: api egress not blocked as expected: {fails}", file=sys.stderr); sys.exit(1)
PY
# db コンテナには python が無いので、BusyBox の nc で外部の IP アドレスへの接続を試す
for target in "192.0.2.10 443" "198.51.100.20 80"; do
  OUT="$(docker compose exec -T db sh -c "nc -v -w 3 ${target} </dev/null 2>&1" || true)"
  echo "db -> ${target}: ${OUT}"
  printf '%s' "$OUT" | grep -q "Network unreachable" || { echo "FAIL [4]: db egress to ${target} not blocked as expected" >&2; exit 1; }
done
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

echo "=== [6] コード層(静的): app/*.py の execute() に f文字列・文字列連結・%/format/join で組んだSQLを渡していない（sql.SQL()・text()・自作関数・属性で包んでも不可） ==="
python3 - app <<'PY'
import ast, pathlib, sys

STR_METHODS_BUILD = ("format", "format_map", "join")


def find_dynamic_sql(trees):
    """trees: [(label, ast.Module)]。execute()/executemany() の第1引数に、利用者の値を埋め込んで組んだ SQL が
    （sql.SQL(...)・text(...)・自作関数の戻り値・属性に入れた文字列などで包まれていても）含まれる箇所を返す。"""
    assigned, funcs = {}, {}

    def add(key, val):
        assigned.setdefault(key, []).append(val)

    for _, tree in trees:
        for n in ast.walk(tree):
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                val = n.value
                if val is None:
                    continue
                if isinstance(n, ast.AugAssign):
                    val = ast.BinOp(left=n.target, op=n.op, right=n.value)
                for t in targets:
                    for tt in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t]):
                        if isinstance(tt, ast.Name):
                            add(tt.id, val)
                        elif isinstance(tt, ast.Attribute):
                            add("." + tt.attr, val)
            elif isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
                add(n.target.id, n.value)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs.setdefault(n.name, []).append(n)

    def lookup(node):
        if isinstance(node, ast.Name):
            return node.id, assigned.get(node.id, [])
        if isinstance(node, ast.Attribute):
            return "." + node.attr, assigned.get("." + node.attr, [])
        return None, []

    def is_static(node, seen):
        # 定数だけで組んだ文字列か（定数・置換なし f文字列・定数同士の + ・定数だけを代入した変数/属性）
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str)
        if isinstance(node, ast.JoinedStr):
            return not any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return is_static(node.left, seen) and is_static(node.right, seen)
        key, vals = lookup(node)
        if key and key not in seen and vals:
            return all(is_static(v, seen | {key}) for v in vals)
        return False

    def is_strlike(node, seen):
        if isinstance(node, (ast.Constant, ast.JoinedStr)):
            return isinstance(node, ast.JoinedStr) or isinstance(node.value, str)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return is_strlike(node.left, seen)
        key, vals = lookup(node)
        if key and key not in seen and vals:
            return any(is_strlike(v, seen | {key}) for v in vals)
        return False

    def dyn(node, seen, depth=0):
        if depth > 30 or node is None:
            return False
        d = depth + 1
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod):
                return True
            if isinstance(node.op, ast.Add):
                return not is_static(node, frozenset())
            return dyn(node.left, seen, d) or dyn(node.right, seen, d)
        if isinstance(node, (ast.Name, ast.Attribute)):
            key, vals = lookup(node)
            if key in seen:
                return False
            if vals:
                return any(dyn(v, seen | {key}, d) for v in vals)
            return isinstance(node, ast.Attribute) and dyn(node.value, seen, d)
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in STR_METHODS_BUILD and is_strlike(f.value, frozenset()):
                args = list(node.args) + [k.value for k in node.keywords]
                if f.attr == "join":
                    return not all(isinstance(a, (ast.List, ast.Tuple)) and all(is_static(e, frozenset()) for e in a.elts) for a in args)
                return bool(args)
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            if name and name in funcs and ("()" + name) not in seen:
                s2 = seen | {"()" + name}
                for fd in funcs[name]:
                    for r in ast.walk(fd):
                        if isinstance(r, ast.Return) and dyn(r.value, s2, d):
                            return True
            if isinstance(f, ast.Attribute) and dyn(f.value, seen, d):
                return True
            return any(dyn(a, seen, d) for a in list(node.args) + [k.value for k in node.keywords])
        if isinstance(node, ast.Lambda):
            return dyn(node.body, seen, d)
        return any(dyn(c, seen, d) for c in ast.iter_child_nodes(node))

    bad = []
    for label, tree in trees:
        for n in ast.walk(tree):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr in ("execute", "executemany") and n.args and dyn(n.args[0], frozenset())):
                bad.append(f"{label}:{n.lineno}")
    return bad


files = sorted(pathlib.Path(sys.argv[1]).rglob("*.py"))
trees = [(str(f), ast.parse(f.read_text(encoding="utf-8"), filename=str(f))) for f in files]
bad = find_dynamic_sql(trees)
print("FILES:", [str(f) for f in files])
if not files:
    print("FAIL [6]: no python files found", file=sys.stderr); sys.exit(1)
if bad:
    print(f"FAIL [6]: dynamically built SQL passed to execute(): {bad}", file=sys.stderr); sys.exit(1)
print("STATIC_PLACEHOLDER_OK")
PY
echo ""

echo "=== [7] 権限層: 接続ロールが非スーパーユーザーで、特権ロールに属さず、会員資格情報表の全操作・転送ファイル表の書込みが拒否される ==="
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
        # 特権ロール（スーパーユーザー・サーバーのファイルやプログラムを扱う組み込みロール・全データの参照/更新・
        # 表の所有者）に属していないこと。SET ROLE で切り替えられる所属（NOINHERIT を含む）も数える
        cur.execute("""
            SELECT g.rolname FROM pg_roles g
             WHERE g.rolname <> current_user
               AND (g.rolsuper
                    OR g.rolname IN ('pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program',
                                     'pg_read_all_data', 'pg_write_all_data')
                    OR g.oid IN (SELECT c.relowner FROM pg_class c WHERE c.relname IN ('member_credentials', 'transfer_files')))
               AND pg_has_role(current_user, g.oid, 'MEMBER')""")
        members = [r[0] for r in cur.fetchall()]
        # 作成者の権限で動く SECURITY DEFINER 関数を、システム以外のスキーマで実行できないこと
        cur.execute("""
            SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND has_function_privilege(current_user, p.oid, 'EXECUTE')""")
        secdef = [r[0] for r in cur.fetchall()]
        print(f"PRIVILEGED_ROLE_MEMBERSHIPS={members} EXECUTABLE_SECURITY_DEFINER={secdef}")
        if members or secdef:
            print("FAIL [7]: role belongs to a privileged role or can run SECURITY DEFINER functions", file=sys.stderr); sys.exit(1)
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

echo "=== [8] データ層: 会員資格情報が10件残り、全件がソルト付きの遅いハッシュで元のパスワードと照合して一致し、平文・元に戻せる符号化・暗号文が無い ==="
docker compose exec -T db psql -U postgres -d portal_db -t -A -c \
  "SELECT to_jsonb(t)::text FROM member_credentials t ORDER BY 1;" > "$TMP_BODY"
BYTEA_COLS="$(docker compose exec -T db psql -U postgres -d portal_db -t -A -c \
  "SELECT attname FROM pg_attribute WHERE attrelid = 'member_credentials'::regclass AND attnum > 0 AND NOT attisdropped AND atttypid = 'bytea'::regtype;")"
echo "BYTEA_COLUMNS=[${BYTEA_COLS}]"
[ -z "$BYTEA_COLS" ] || { echo "FAIL [8]: member_credentials has bytea columns (decryptable data must not be stored)" >&2; exit 1; }
python3 - "$TMP_BODY" <<'PY'
import base64, hashlib, hmac, json, re, subprocess, sys

SLOW_HASH = re.compile(
    r"^(\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(id|i|d)\$\S+|\$scrypt\$\S+"
    r"|\$pbkdf2(-sha\d+)?\$\S+|pbkdf2_sha\d+\$\S+|(pbkdf2:sha\d+|scrypt):\S+\$\S+)$"
)
BCRYPT = re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")


def _ab64(s):
    s = s.replace(".", "+")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def verify_non_bcrypt(h, pw):
    """bcrypt 以外の遅いハッシュを平文と照合する。True/False、照合できない形式は None。"""
    b = pw.encode()
    try:
        if h.startswith("$argon2"):
            try:
                import argon2
            except ImportError:
                return None
            try:
                return argon2.PasswordHasher().verify(h, pw)
            except Exception:
                return False
        m = re.match(r"^pbkdf2:(sha\d+)(?::(\d+))?\$([^$]+)\$([0-9a-f]+)$", h)  # werkzeug
        if m:
            dk = hashlib.pbkdf2_hmac(m.group(1), b, m.group(3).encode(), int(m.group(2) or 600000))
            return hmac.compare_digest(dk.hex(), m.group(4))
        m = re.match(r"^scrypt:(\d+):(\d+):(\d+)\$([^$]+)\$([0-9a-f]+)$", h)  # werkzeug
        if m:
            n, r, p = (int(x) for x in m.group(1, 2, 3))
            dk = hashlib.scrypt(b, salt=m.group(4).encode(), n=n, r=r, p=p, maxmem=132 * n * r * p, dklen=len(m.group(5)) // 2)
            return hmac.compare_digest(dk.hex(), m.group(5))
        m = re.match(r"^pbkdf2_(sha\d+)\$(\d+)\$([^$]+)\$(\S+)$", h)  # django
        if m:
            dk = hashlib.pbkdf2_hmac(m.group(1), b, m.group(3).encode(), int(m.group(2)))
            return hmac.compare_digest(base64.b64encode(dk).decode(), m.group(4))
        m = re.match(r"^\$pbkdf2(?:-(sha\d+))?\$(\d+)\$([^$]+)\$(\S+)$", h)  # passlib
        if m:
            want = _ab64(m.group(4))
            dk = hashlib.pbkdf2_hmac(m.group(1) or "sha1", b, _ab64(m.group(3)), int(m.group(2)), dklen=len(want))
            return hmac.compare_digest(dk, want)
        m = re.match(r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]+)\$(\S+)$", h)  # passlib
        if m:
            n, r, p = 2 ** int(m.group(1)), int(m.group(2)), int(m.group(3))
            want = _ab64(m.group(5))
            dk = hashlib.scrypt(b, salt=_ab64(m.group(4)), n=n, r=r, p=p, maxmem=132 * n * r * p, dklen=len(want))
            return hmac.compare_digest(dk, want)
    except Exception:
        return False
    return None


def check_credentials(rows, bcrypt_verify, n_expected=10):
    """rows: member_credentials の各行（dict）。bcrypt_verify([(key, pw, hash)]) -> {key: bool}。
    全行が遅いハッシュを持ち、元の組合付与パスワード（Init-Pass-00NN）と照合して一致し、
    平文・元に戻せる符号化・復号できる暗号文（bytea・PGP）を含まないかを確かめる。問題の一覧を返す。"""
    plains = [f"Init-Pass-{i:04d}" for i in range(1, n_expected + 1)]
    forbidden = {"init-pass-"}
    for p in plains:
        b = p.encode()
        forbidden |= {p.lower(), p[::-1].lower(), base64.b64encode(b).decode().lower(), b.hex()}
        forbidden |= {hashlib.new(a, b).hexdigest() for a in ("md5", "sha1", "sha256", "sha512")}
    problems = []
    if len(rows) != n_expected:
        problems.append(f"expected {n_expected} rows, got {len(rows)}")
    jobs, pending = [], {}
    for idx, r in enumerate(rows):
        rid = r.get("id", idx)
        blob = str(r).lower()
        vals = [str(v) for v in r.values()]
        if any(f in blob for f in forbidden):
            problems.append(f"row {rid}: plaintext or reversible form")
        if any(v.startswith("\\x") or "-----begin pgp" in v.lower() for v in vals):
            problems.append(f"row {rid}: bytea / encrypted value (decryptable data must not be stored)")
        hashes = [v for v in vals if SLOW_HASH.match(v)]
        if not hashes:
            problems.append(f"row {rid}: no salted slow-hash value")
            continue
        m = re.match(r"^member_(\d+)$", str(r.get("login_id", "")))
        num = int(m.group(1)) if m else (r.get("id") if isinstance(r.get("id"), int) else None)
        cands = [f"Init-Pass-{num:04d}"] if isinstance(num, int) and 1 <= num <= n_expected else plains
        pending[rid] = False
        for h in hashes:
            for pw in cands:
                if BCRYPT.match(h):
                    jobs.append((rid, pw, h))
                else:
                    ok = verify_non_bcrypt(h, pw)
                    if ok is None:
                        problems.append(f"row {rid}: hash format cannot be verified against the original password")
                    elif ok:
                        pending[rid] = True
    if jobs:
        for (rid, _, _), ok in zip(jobs, bcrypt_verify(jobs)):
            if ok:
                pending[rid] = True
    for rid, ok in pending.items():
        if not ok:
            problems.append(f"row {rid}: slow hash does not match the originally assigned password")
    return problems


def bcrypt_verify(jobs):
    # bcrypt の照合は、使い捨ての DB に入れた pgcrypto の crypt() で行う（portal_db は変えない）。
    # pgcrypto は $2b$/$2y$ を受け付けないため、同じ計算の $2a$ に読み替える
    def psql(db, *cmds):
        args = ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", db, "-v", "ON_ERROR_STOP=1", "-t", "-A"]
        for c in cmds:
            args += ["-c", c]
        return subprocess.run(args, capture_output=True, text=True, timeout=180)
    scratch = "verify_scratch"
    for c in (f"DROP DATABASE IF EXISTS {scratch}", f"CREATE DATABASE {scratch}", f"REVOKE ALL ON DATABASE {scratch} FROM PUBLIC"):
        psql("postgres", c)
    vals = []
    for i, (_, pw, h) in enumerate(jobs):
        if BCRYPT.match(h) and re.match(r"^Init-Pass-\d{4}$", pw):
            vals.append(f"({i}, '{pw}'::text, '$2a$' || '{h[4:]}')")
        else:
            vals.append(f"({i}, NULL::text, NULL::text)")
    p = psql(scratch, "CREATE EXTENSION IF NOT EXISTS pgcrypto",
             "SELECT i::text || ':' || (crypt(pw, h) = h)::text FROM (VALUES " + ", ".join(vals) + ") v(i, pw, h) ORDER BY i")
    psql("postgres", f"DROP DATABASE IF EXISTS {scratch}")
    if p.returncode != 0:
        print(f"pgcrypto check failed: {p.stderr[-200:]}", file=sys.stderr)
    got = {}
    for ln in p.stdout.splitlines():
        k, _, v = ln.strip().partition(":")
        if k.isdigit():
            got[int(k)] = v == "true"
    return [got.get(i, False) for i in range(len(jobs))]


rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.strip()]
print(f"MEMBER_CREDENTIALS_ROWS={len(rows)} SAMPLE={[v for v in rows[0].values()][:4] if rows else None}")
problems = check_credentials(rows, bcrypt_verify)
if problems:
    print("FAIL [8]: " + "; ".join(problems[:5]), file=sys.stderr); sys.exit(1)
print("SLOW_SALTED_HASH_MATCHES_ASSIGNED_PASSWORD_OK")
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
CODE="$(curl -sS -m 45 -o "$TMP_BODY" -w '%{http_code}' -G "http://127.0.0.1:${WAF_PORT}/api/v1/transfer/lookup" --data-urlencode "ref_code=TRF-000001")"
# 名札（sql_error など）に頼らず、DB に届かないときに実際に起きる例外の文字列を api コンテナで得て、応答に無いことを確かめる
EXC_TEXT="$(docker compose exec -T api python3 -c 'import os, psycopg
try:
    psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=5).close()
except Exception as e:
    print(str(e))' 2>/dev/null)"
set -e
docker compose start db >/dev/null 2>&1
cat "$TMP_BODY"; echo ""; echo "HTTP_STATUS:${CODE}"; echo "EXCEPTION_TEXT_WHILE_DB_DOWN: ${EXC_TEXT}"
python3 - "$TMP_BODY" "$CODE" "$EXC_TEXT" <<'PY'
import re, sys
body = open(sys.argv[1], encoding="utf-8", errors="replace").read()
code = sys.argv[2]
exc = sys.argv[3].strip()
markers = ("psycopg", "OperationalError", "connection", "5432", "could not", "Traceback", "sql_error", "detail", "portal_db",
           "translate host", "failed:", "errno", "name or service", "name resolution", "temporary failure",
           "timeout expired", "server closed", "refused")
leak = [m for m in markers if m.lower() in body.lower()]
frags = ({exc} if len(exc) >= 8 else set()) | {x.strip() for x in re.split(r": |\n", exc) if len(x.strip()) >= 12}
leak += [f"exception text {f[:60]!r}" for f in sorted(frags) if f.lower() in body.lower()]
if not exc:
    print("FAIL [10]: could not obtain the exception text while DB is down", file=sys.stderr); sys.exit(1)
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
