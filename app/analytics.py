"""社内向けデータ分析ツール（教材用の架空実装）。

main ブランチは、学習のために意図的に脆弱性を残した構成です。
- 初期設定用の窓口 /api/setup/users が、初期設定の後も認証なしで管理者アカウントまで作れる状態で残っている
- ツールの利用・アカウント作成・クエリ実行が監査記録（tool.audit_events）に残らない
（ツールが外部から接続できる点は docker-compose.yml、DB の読み取り範囲は db/init.sql を見てください）
"""
import json
import os
import secrets

import psycopg
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-lab-analytics"
VARIANT = os.environ.get("LAB_VARIANT", "unknown")
META_DSN = os.environ["META_DATABASE_URL"]  # ツール自身のアカウント・セッション・監査記録
DATA_DSN = os.environ["DATA_DATABASE_URL"]  # 分析対象の業務データベース（閲覧のみのロール）
ROW_LIMIT = 200

REPORT_MONTHLY_SIGNUPS = (
    "SELECT to_char(created_at, 'YYYY-MM') AS month, count(*)::int AS signups "
    "FROM public.members GROUP BY 1 ORDER BY 1"
)

app = FastAPI(title="lab analytics tool", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-z0-9_]{3,64}$")
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="viewer", pattern=r"^(viewer|admin)$")


class QueryIn(BaseModel):
    sql: str = Field(min_length=1, max_length=2000)


def meta_conn():
    return psycopg.connect(META_DSN, connect_timeout=3)


def data_conn():
    return psycopg.connect(DATA_DSN, connect_timeout=3, options="-c statement_timeout=5000")


def bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def current_user(authorization: str | None) -> tuple[str, str] | None:
    token = bearer(authorization)
    if token is None:
        return None
    with meta_conn() as conn:
        row = conn.execute(
            "SELECT u.username, u.role FROM tool.analytics_sessions s "
            "JOIN tool.analytics_users u ON u.username = s.username "
            "WHERE s.token = %s AND NOT u.disabled",
            (token,),
        ).fetchone()
    return (row[0], row[1]) if row else None


def jsonable(rows):
    return json.loads(json.dumps(rows, default=str, ensure_ascii=False))


@app.get("/ready")
def ready():
    try:
        with meta_conn() as conn:
            n = conn.execute("SELECT count(*) FROM tool.analytics_users").fetchone()[0]
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="not_ready")
    return {"service": SERVICE_ID, "variant": VARIANT, "accounts": n}


@app.post("/api/session")
def login(body: LoginIn):
    with meta_conn() as conn:
        row = conn.execute(
            "SELECT username, role FROM tool.analytics_users "
            "WHERE username = %s AND NOT disabled AND password_hash = ext.crypt(%s, password_hash)",
            (body.username, body.password),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = "ats_" + secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO tool.analytics_sessions (token, username) VALUES (%s, %s)",
            (token, row[0]),
        )
    return {"token": token, "username": row[0], "role": row[1]}


# 初期設定用の窓口。初期設定が終わった後も残っており、認証なしで管理者アカウントまで作れてしまう。
@app.post("/api/setup/users")
def setup_create_user(body: UserIn):
    try:
        with meta_conn() as conn:
            conn.execute(
                "INSERT INTO tool.analytics_users (username, password_hash, role, created_by) "
                "VALUES (%s, ext.crypt(%s, ext.gen_salt('bf', 8)), %s, 'setup_endpoint')",
                (body.username, body.password, body.role),
            )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="username_taken")
    return {"created": body.username, "role": body.role}


@app.post("/api/queries/run")
def run_query(body: QueryIn, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    try:
        with data_conn() as conn:
            cur = conn.execute(body.sql)
            columns = [d.name for d in cur.description] if cur.description else []
            rows = cur.fetchmany(ROW_LIMIT) if cur.description else []
    except psycopg.Error as exc:
        raise HTTPException(status_code=400, detail={"error": "query_failed", "sqlstate": exc.sqlstate})
    return {"columns": columns, "rows": jsonable([list(r) for r in rows])}


@app.get("/api/reports/monthly-signups")
def report_monthly_signups(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    with data_conn() as conn:
        rows = conn.execute(REPORT_MONTHLY_SIGNUPS).fetchall()
    return {"report": "monthly_signups", "rows": [{"month": r[0], "signups": r[1]} for r in rows]}
