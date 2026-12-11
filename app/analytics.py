"""社内向けデータ分析ツール（教材用の架空実装）— solution ブランチ。

- 層1：アカウント作成は、ログイン済みの管理者だけができる（未認証 401／権限不足 403）
- 層4：アカウント作成（許可・拒否）・ログイン（成功・失敗）・クエリ実行・アカウント一覧の点検を
       tool.audit_events に記録する。パスワード・トークン・SQL本文・結果の中身は記録しない
（層2の外部公開は docker-compose.yml、層3の DB 権限は db/init.sql を見てください）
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
DATA_DSN = os.environ["DATA_DATABASE_URL"]  # 分析対象の業務データベース（集計ビューだけを読めるロール）
ROW_LIMIT = 200

# 生の会員テーブルではなく、集計用ビューから読む
REPORT_MONTHLY_SIGNUPS = "SELECT month, signups FROM analytics.monthly_signups ORDER BY month"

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


def audit(
    actor: str | None,
    action: str,
    target: str | None,
    decision: str,
    detail: str | None = None,
    *,
    conn: psycopg.Connection | None = None,
) -> None:
    """監査記録を1行書く。書けなければ例外のまま 500 で止める（記録なしで処理を続けない）。"""
    sql = "INSERT INTO tool.audit_events (actor, action, target, decision, detail) VALUES (%s, %s, %s, %s, %s)"
    params = (actor, action, target, decision, detail)
    if conn is not None:
        conn.execute(sql, params)
        return
    with meta_conn() as c:
        c.execute(sql, params)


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
        token = None
        if row is None:
            audit(None, "login", body.username, "denied", "invalid_credentials", conn=conn)
        else:
            token = "ats_" + secrets.token_urlsafe(24)
            conn.execute(
                "INSERT INTO tool.analytics_sessions (token, username) VALUES (%s, %s)",
                (token, row[0]),
            )
            audit(row[0], "login", row[0], "allowed", conn=conn)
    if row is None:
        raise HTTPException(status_code=401, detail="invalid_credentials")
    return {"token": token, "username": row[0], "role": row[1]}


# アカウント作成は、ログイン済みの管理者だけができる（初期設定用の認証なし窓口は閉じた）
@app.post("/api/setup/users")
def create_user(body: UserIn, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if user is None:
        audit(None, "user_create", body.username, "denied", "authentication_required")
        raise HTTPException(status_code=401, detail="authentication_required")
    if user[1] != "admin":
        audit(user[0], "user_create", body.username, "denied", "admin_required")
        raise HTTPException(status_code=403, detail="admin_required")
    try:
        with meta_conn() as conn:
            conn.execute(
                "INSERT INTO tool.analytics_users (username, password_hash, role, created_by) "
                "VALUES (%s, ext.crypt(%s, ext.gen_salt('bf', 8)), %s, %s)",
                (body.username, body.password, body.role, user[0]),
            )
            audit(user[0], "user_create", body.username, "allowed", f"role={body.role}", conn=conn)
    except psycopg.errors.UniqueViolation:
        audit(user[0], "user_create", body.username, "failed", "username_taken")
        raise HTTPException(status_code=409, detail="username_taken")
    return {"created": body.username, "role": body.role}


# アカウントの棚卸し（作成していないアカウントが無いかを点検するための一覧）
@app.get("/api/admin/accounts")
def list_accounts(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if user is None:
        audit(None, "account_review", "analytics_users", "denied", "authentication_required")
        raise HTTPException(status_code=401, detail="authentication_required")
    if user[1] != "admin":
        audit(user[0], "account_review", "analytics_users", "denied", "admin_required")
        raise HTTPException(status_code=403, detail="admin_required")
    with meta_conn() as conn:
        rows = conn.execute(
            "SELECT username, role, created_by, created_at, disabled FROM tool.analytics_users ORDER BY created_at, username"
        ).fetchall()
        audit(user[0], "account_review", "analytics_users", "allowed", f"rows={len(rows)}", conn=conn)
    return {
        "accounts": jsonable(
            [{"username": r[0], "role": r[1], "created_by": r[2], "created_at": r[3], "disabled": r[4]} for r in rows]
        )
    }


@app.post("/api/queries/run")
def run_query(body: QueryIn, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if user is None:
        audit(None, "query_run", "adhoc_sql", "denied", "authentication_required")
        raise HTTPException(status_code=401, detail="authentication_required")
    try:
        with data_conn() as conn:
            cur = conn.execute(body.sql)
            columns = [d.name for d in cur.description] if cur.description else []
            rows = cur.fetchmany(ROW_LIMIT) if cur.description else []
    except psycopg.Error as exc:
        audit(user[0], "query_run", "adhoc_sql", "failed", f"sqlstate={exc.sqlstate}")
        raise HTTPException(status_code=400, detail={"error": "query_failed", "sqlstate": exc.sqlstate})
    audit(user[0], "query_run", "adhoc_sql", "allowed", f"rows={len(rows)}")
    return {"columns": columns, "rows": jsonable([list(r) for r in rows])}


@app.get("/api/reports/monthly-signups")
def report_monthly_signups(authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    if user is None:
        audit(None, "report_run", "monthly_signups", "denied", "authentication_required")
        raise HTTPException(status_code=401, detail="authentication_required")
    with data_conn() as conn:
        rows = conn.execute(REPORT_MONTHLY_SIGNUPS).fetchall()
    audit(user[0], "report_run", "monthly_signups", "allowed", f"rows={len(rows)}")
    return {"report": "monthly_signups", "rows": [{"month": r[0], "signups": r[1]} for r in rows]}
