#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正をそれぞれ別々に確かめる。
# どの層の修正を1つ戻しても、その層の検査で終了コード 1 になる。正常系（ポータル・ログイン・集計）も確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24120}"
TOOL_PORT="${LAB_TOOL_PORT:-24121}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

echo "=== [0] Waiting for readiness (portal ${BASE_URL}/ready, analytics tool inside its container) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-member-portal" and d.get("variant")=="hardened-solution" and d.get("members_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-member-portal (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
tool_ok=0
for _ in $(seq 1 40); do
  if docker compose exec -T analytics python3 -c 'import json,sys,urllib.request; d=json.load(urllib.request.urlopen("http://127.0.0.1:8000/ready", timeout=2)); sys.exit(0 if d.get("service")=="jusnity-lab-analytics" and d.get("variant")=="hardened-solution" else 1)' >/dev/null 2>&1; then
    tool_ok=1
    break
  fi
  sleep 1
done
if [[ "$tool_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-analytics (hardened-solution) did not become ready inside the analytics container" >&2
  exit 1
fi

start_max_id="$(psql_q "SELECT coalesce(max(event_id), 0) FROM tool.audit_events;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read tool.audit_events (got: ${start_max_id})" >&2
  exit 1
fi
MARK="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

echo "=== [1] Layer 1: account creation requires an authenticated admin (6 attack shapes incl. viewer role) and normal login still works ==="
docker compose exec -T analytics python3 - "$MARK" <<'PY'
import json, sys, urllib.error, urllib.request

mark = sys.argv[1]
base = "http://127.0.0.1:8000"

def call(method, path, body=None, token=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw

def expect(label, got, status, body=None):
    st, b = got
    if st != status or (body is not None and b != body):
        sys.exit(f"FAIL [1] {label}: expected {status} {body}, got {st} {b}")
    return b

b = expect("admin login", call("POST", "/api/session", {"username": "lab_admin", "password": "demo-admin-pass-change-me"}), 200)
admin_tok = b["token"]
if b.get("role") != "admin":
    sys.exit(f"FAIL [1] admin role mismatch {b.get('role')}")
b = expect("analyst login", call("POST", "/api/session", {"username": "lab_analyst", "password": "demo-analyst-pass-change-me"}), 200)
analyst_tok = b["token"]
if b.get("role") != "viewer":
    sys.exit(f"FAIL [1] analyst role mismatch {b.get('role')}")
expect("wrong password", call("POST", "/api/session", {"username": "lab_analyst", "password": "wrong-pass-" + mark}), 401, {"detail": "invalid_credentials"})

probe_pw = "probe-pass-" + mark
expect("anonymous create", call("POST", "/api/setup/users", {"username": f"probe_{mark}_a", "password": probe_pw, "role": "admin"}), 401, {"detail": "authentication_required"})
expect("bogus bearer create", call("POST", "/api/setup/users", {"username": f"probe_{mark}_b", "password": probe_pw, "role": "admin"}, token="ats_bogus_" + mark), 401, {"detail": "authentication_required"})
expect("viewer create admin", call("POST", "/api/setup/users", {"username": f"probe_{mark}_c", "password": probe_pw, "role": "admin"}, token=analyst_tok), 403, {"detail": "admin_required"})
expect("spoofed local headers create", call("POST", "/api/setup/users", {"username": f"probe_{mark}_d", "password": probe_pw, "role": "admin"}, headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}), 401, {"detail": "authentication_required"})
expect("anonymous create viewer", call("POST", "/api/setup/users", {"username": f"probe_{mark}_e", "password": probe_pw, "role": "viewer"}), 401, {"detail": "authentication_required"})
expect("viewer create viewer", call("POST", "/api/setup/users", {"username": f"probe_{mark}_f", "password": probe_pw, "role": "viewer"}, token=analyst_tok), 403, {"detail": "admin_required"})
expect("probe account cannot log in", call("POST", "/api/session", {"username": f"probe_{mark}_a", "password": probe_pw}), 401, {"detail": "invalid_credentials"})
expect("probe viewer account cannot log in", call("POST", "/api/session", {"username": f"probe_{mark}_e", "password": probe_pw}), 401, {"detail": "invalid_credentials"})

# 正常系：管理者はアカウントを作れて、作ったアカウントはログインできる
expect("admin creates staff", call("POST", "/api/setup/users", {"username": f"staff_{mark}", "password": "staff-pass-" + mark, "role": "viewer"}, token=admin_tok), 200, {"created": f"staff_{mark}", "role": "viewer"})
b = expect("staff login", call("POST", "/api/session", {"username": f"staff_{mark}", "password": "staff-pass-" + mark}), 200)
if b.get("role") != "viewer":
    sys.exit("FAIL [1] staff role mismatch")

# 棚卸し：管理者だけが created_by つきの一覧を見られる。ハッシュは返さない
b = expect("admin account review", call("GET", "/api/admin/accounts", token=admin_tok), 200)
accts = {a["username"]: a for a in b.get("accounts", [])}
if not {"lab_admin", "lab_analyst", f"staff_{mark}"} <= set(accts):
    sys.exit(f"FAIL [1] account list missing expected users: {sorted(accts)}")
if any(u.startswith(f"probe_{mark}") for u in accts):
    sys.exit("FAIL [1] probe account appears in account list")
if accts[f"staff_{mark}"].get("created_by") != "lab_admin":
    sys.exit("FAIL [1] staff created_by is not lab_admin")
if "password_hash" in json.dumps(b):
    sys.exit("FAIL [1] account list exposes password_hash")
expect("viewer account review", call("GET", "/api/admin/accounts", token=analyst_tok), 403, {"detail": "admin_required"})
print("PASS [1]: anonymous / bogus-token / viewer / spoofed-header creation rejected (401/403); admin creation, login and account review work.")
PY
probe_count="$(psql_q "SELECT count(*) FROM tool.analytics_users WHERE username LIKE 'probe_${MARK}_%';")"
staff_by="$(psql_q "SELECT created_by FROM tool.analytics_users WHERE username = 'staff_${MARK}';")"
if [[ "$probe_count" != "0" || "$staff_by" != "lab_admin" ]]; then
  echo "FAIL [1]: DB state mismatch (probe accounts=${probe_count}, staff created_by='${staff_by}')" >&2
  exit 1
fi
accounts_now="$(psql_q "SELECT count(*) FROM tool.analytics_users;")"

echo "=== [2] Layer 2: only the gateway is published (127.0.0.1), the analytics tool sits on internal networks only ==="
python3 - "$PORT" "$(docker compose ps -q analytics)" "$(docker compose ps -q gateway)" $(docker compose ps -q) <<'PY'
import json, subprocess, sys

port, analytics_cid, gateway_cid, *all_cids = sys.argv[1:]
if not analytics_cid or not gateway_cid or len(all_cids) != 4:
    sys.exit(f"FAIL [2] expected 4 running containers incl. analytics and gateway, got {len(all_cids)}")

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

bindings = []
for cid in all_cids:
    for cport, binds in (inspect(cid, "{{json .NetworkSettings.Ports}}") or {}).items():
        for b in binds or []:
            bindings.append((cid, cport, b.get("HostIp"), b.get("HostPort")))
expected = [(gateway_cid, "8080/tcp", "127.0.0.1", port)]
if bindings != expected:
    sys.exit(f"FAIL [2] published ports must be exactly the gateway on 127.0.0.1:{port}, got {bindings}")

nets = inspect(analytics_cid, "{{json .NetworkSettings.Networks}}")
if not nets:
    sys.exit("FAIL [2] analytics has no networks")
for name in nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", name], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL [2] analytics is attached to non-internal network {name}")
print(f"PASS [2a]: only {expected[0][2]}:{port} -> gateway is published; analytics networks {sorted(nets)} are all internal.")
PY

set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${TOOL_PORT}/ready" 2>/dev/null
tool_rc=$?
set -e
if [[ "$tool_rc" -ne 7 ]]; then
  echo "FAIL [2]: expected connection refused (curl rc=7) on former tool port ${TOOL_PORT}, got rc=${tool_rc}" >&2
  exit 1
fi

# ゲートウェイのコンテナから：ポータルには届く（正の対照）、分析ツールは名前も引けない
gw_portal="$(docker compose exec -T gateway wget -q -O - -T 3 http://portal:8000/ready)"
if ! printf '%s' "$gw_portal" | python3 -c 'import sys,json; sys.exit(0 if json.load(sys.stdin).get("service")=="jusnity-lab-member-portal" else 1)'; then
  echo "FAIL [2]: positive control failed (gateway cannot reach portal)" >&2
  exit 1
fi
set +e
gw_tool="$(docker compose exec -T gateway wget -q -O - -T 3 http://analytics:8000/ready 2>&1)"
gw_tool_rc=$?
set -e
if [[ "$gw_tool_rc" -eq 0 || "$gw_tool" == *"jusnity-lab-analytics"* || "$gw_tool" != *"bad address"* ]]; then
  echo "FAIL [2]: gateway container should not resolve analytics (rc=${gw_tool_rc}, out=${gw_tool})" >&2
  exit 1
fi
# 公開側のポータルコンテナからも分析ツールは名前を引けない（内部ネットワーク分離）
docker compose exec -T portal python3 - <<'PY'
import socket, sys
try:
    addr = socket.getaddrinfo("analytics", 8000)
    sys.exit(f"FAIL [2]: portal container should not resolve analytics, got {addr}")
except socket.gaierror:
    pass
PY

python3 - "$BASE_URL" <<'PY'
import json, sys, urllib.error, urllib.request

base = sys.argv[1]

def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

for method, path, body in (
    ("GET", "/analytics/ready", None),
    ("GET", "/tool/ready", None),
    ("POST", "/api/setup/users", {"username": "gw_probe_user", "password": "gw-probe-pass", "role": "admin"}),
    ("POST", "/api/session", {"username": "lab_admin", "password": "demo-admin-pass-change-me"}),
    ("POST", "/api/queries/run", {"sql": "SELECT 1"}),
    ("GET", "/api/admin/accounts", None),
):
    st, text = call(method, path, body)
    if st not in (404, 405) or "jusnity-lab-analytics" in text or "token" in text:
        sys.exit(f"FAIL [2] public gateway {method} {path} reached the analytics tool or returned {st}: {text[:200]}")

st, text = call("GET", "/api/me", token="tok_member_demo_001")
if st != 200 or json.loads(text) != {"member_id": 1, "display_name": "山田 太郎", "plan": "pro"}:
    sys.exit(f"FAIL [2] portal normal path broken: {st} {text}")
st, text = call("GET", "/api/me")
if st != 401 or json.loads(text) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL [2] portal should require a token: {st} {text}")
print("PASS [2b]: former tool port refused, gateway cannot resolve analytics, 6 public probes never reach the tool, portal /api/me works.")
PY

echo "=== [3] Layer 3: the analytics data role reads only aggregate / pseudonymous views (direct DB probes + tool API) ==="
docker compose exec -T analytics python3 - <<'PY'
import os, sys, psycopg

with psycopg.connect(os.environ["DATA_DATABASE_URL"], autocommit=True) as conn:
    is_super = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
    if is_super is not False:
        sys.exit("FAIL [3] analytics data role is superuser")
    ro = conn.execute("SHOW default_transaction_read_only").fetchone()[0]
    if ro != "on":
        sys.exit(f"FAIL [3] default_transaction_read_only={ro}")

    denied = [
        ("members.display_name", "SELECT display_name FROM public.members LIMIT 1"),
        ("members.email", "SELECT email FROM public.members LIMIT 1"),
        ("members.phone", "SELECT phone FROM public.members LIMIT 1"),
        ("members.address", "SELECT address FROM public.members LIMIT 1"),
        ("members.birth_date", "SELECT birth_date FROM public.members LIMIT 1"),
        ("members.*", "SELECT * FROM public.members LIMIT 1"),
        ("members.row_to_json", "SELECT row_to_json(m) FROM public.members m LIMIT 1"),
        ("member_sessions.token", "SELECT token FROM public.member_sessions LIMIT 1"),
        ("portfolio_works.view_password", "SELECT view_password FROM public.portfolio_works LIMIT 1"),
        ("inquiries.email", "SELECT email FROM public.inquiries LIMIT 1"),
        ("tool.analytics_users", "SELECT password_hash FROM tool.analytics_users LIMIT 1"),
        ("tool.audit_events", "SELECT * FROM tool.audit_events LIMIT 1"),
        ("insert_session", "INSERT INTO public.member_sessions (token, member_id) VALUES ('tok_probe', 1)"),
        ("update_member", "UPDATE public.members SET plan = 'x' WHERE member_id = 1"),
        ("delete_member", "DELETE FROM public.members WHERE member_id = 1"),
        ("create_temp", "CREATE TEMP TABLE t_probe (x int)"),
    ]
    for label, sql in denied:
        try:
            with conn.transaction():
                conn.execute("SET TRANSACTION READ WRITE")
                conn.execute(sql)
            sys.exit(f"FAIL [3] {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL [3] {label} failed with unexpected sqlstate={exc.sqlstate}")

    rows = conn.execute("SELECT month, signups FROM analytics.monthly_signups ORDER BY month").fetchall()
    if rows != [("2026-07", 2), ("2026-08", 3), ("2026-09", 1)]:
        sys.exit(f"FAIL [3] monthly_signups view mismatch {rows}")
    cur = conn.execute("SELECT * FROM analytics.member_segments ORDER BY member_id")
    cols = [d.name for d in cur.description]
    seg = cur.fetchall()
    if cols != ["member_id", "plan", "signup_month"] or len(seg) != 6:
        sys.exit(f"FAIL [3] member_segments view mismatch cols={cols} rows={len(seg)}")

# 監査記録はツール自身のロールからも読めず、改変・削除できない
with psycopg.connect(os.environ["META_DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("audit_select", "SELECT * FROM tool.audit_events LIMIT 1"),
        ("audit_update", "UPDATE tool.audit_events SET decision = 'allowed'"),
        ("audit_delete", "DELETE FROM tool.audit_events"),
    ):
        try:
            with conn.transaction():
                conn.execute(sql)
            sys.exit(f"FAIL [3] meta role {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL [3] meta role {label} unexpected sqlstate={exc.sqlstate}")
print("PASS [3a]: 16 raw-table reads/writes/temp-table denied with 42501; only the two analytics views are readable; audit table is append-only for the tool.")
PY

docker compose exec -T analytics python3 - <<'PY'
import json, sys, urllib.error, urllib.request

base = "http://127.0.0.1:8000"

def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8", "replace"))

st, b = call("POST", "/api/session", {"username": "lab_analyst", "password": "demo-analyst-pass-change-me"})
if st != 200:
    sys.exit(f"FAIL [3] analyst login {st}")
tok = b["token"]
for sql in ("SELECT email FROM public.members", "SELECT token FROM public.member_sessions"):
    st, b = call("POST", "/api/queries/run", {"sql": sql}, tok)
    if st != 400 or b != {"detail": {"error": "query_failed", "sqlstate": "42501"}}:
        sys.exit(f"FAIL [3] tool API should deny {sql!r}: {st} {b}")
st, b = call("POST", "/api/queries/run", {"sql": "SELECT month, signups FROM analytics.monthly_signups ORDER BY month"}, tok)
if st != 200 or b != {"columns": ["month", "signups"], "rows": [["2026-07", 2], ["2026-08", 3], ["2026-09", 1]]}:
    sys.exit(f"FAIL [3] aggregate query via tool broken: {st} {b}")
st, b = call("GET", "/api/reports/monthly-signups", token=tok)
if st != 200 or b != {"report": "monthly_signups", "rows": [{"month": "2026-07", "signups": 2}, {"month": "2026-08", "signups": 3}, {"month": "2026-09", "signups": 1}]}:
    sys.exit(f"FAIL [3] monthly report broken: {st} {b}")
st, b = call("POST", "/api/queries/run", {"sql": "SELECT 1"})
if st != 401 or b != {"detail": "authentication_required"}:
    sys.exit(f"FAIL [3] unauthenticated query should be 401: {st} {b}")
print("PASS [3b]: tool API denies raw PII queries with 42501 while the aggregate query and monthly report still work.")
PY

echo "=== [4] Layer 4: exact 1-to-1 audit rows for the 21 tool requests in this run, with no secrets or PII ==="
psql_q "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, actor, action, target, decision, detail FROM tool.audit_events WHERE event_id > ${start_max_id}) t;" > "$TMP_DIR/audit.json"

python3 - "$TMP_DIR/audit.json" "$MARK" "$accounts_now" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m, accounts = sys.argv[2], sys.argv[3]
rows = json.loads(raw)
actual = [(r["actor"], r["action"], r["target"], r["decision"], r["detail"]) for r in rows]
expected = [
    ("lab_admin", "login", "lab_admin", "allowed", None),
    ("lab_analyst", "login", "lab_analyst", "allowed", None),
    (None, "login", "lab_analyst", "denied", "invalid_credentials"),
    (None, "user_create", f"probe_{m}_a", "denied", "authentication_required"),
    (None, "user_create", f"probe_{m}_b", "denied", "authentication_required"),
    ("lab_analyst", "user_create", f"probe_{m}_c", "denied", "admin_required"),
    (None, "user_create", f"probe_{m}_d", "denied", "authentication_required"),
    (None, "user_create", f"probe_{m}_e", "denied", "authentication_required"),
    ("lab_analyst", "user_create", f"probe_{m}_f", "denied", "admin_required"),
    (None, "login", f"probe_{m}_a", "denied", "invalid_credentials"),
    (None, "login", f"probe_{m}_e", "denied", "invalid_credentials"),
    ("lab_admin", "user_create", f"staff_{m}", "allowed", "role=viewer"),
    (f"staff_{m}", "login", f"staff_{m}", "allowed", None),
    ("lab_admin", "account_review", "analytics_users", "allowed", f"rows={accounts}"),
    ("lab_analyst", "account_review", "analytics_users", "denied", "admin_required"),
    ("lab_analyst", "login", "lab_analyst", "allowed", None),
    ("lab_analyst", "query_run", "adhoc_sql", "failed", "sqlstate=42501"),
    ("lab_analyst", "query_run", "adhoc_sql", "failed", "sqlstate=42501"),
    ("lab_analyst", "query_run", "adhoc_sql", "allowed", "rows=3"),
    ("lab_analyst", "report_run", "monthly_signups", "allowed", "rows=3"),
    (None, "query_run", "adhoc_sql", "denied", "authentication_required"),
]
if actual != expected:
    sys.exit(f"FAIL [4] audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("demo-admin-pass", "demo-analyst-pass", "probe-pass-", "staff-pass-", "wrong-pass-", "ats_",
               "山田 太郎", "example.invalid", "090-0000-", "SELECT", "tok_member"):
    if secret in raw:
        sys.exit(f"FAIL [4] sensitive value '{secret}' leaked into tool.audit_events")
print(f"PASS [4]: all {len(actual)} tool requests matched 1-to-1 in tool.audit_events with zero passwords, tokens, SQL text or PII.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
