"""会員向けポータル（教材用の架空実装）。

このラボの主題は社内向け分析ツール（analytics.py）の側にあり、
ポータルは「通常の会員向けサービスが動いていること」を確かめるための最小構成です。
"""
import os

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse

SERVICE_ID = "jusnity-lab-member-portal"
VARIANT = os.environ.get("LAB_VARIANT", "unknown")
DSN = os.environ["PORTAL_DATABASE_URL"]

app = FastAPI(title="lab member portal", docs_url=None, redoc_url=None, openapi_url=None)


def conn():
    return psycopg.connect(DSN, connect_timeout=3)


def bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


@app.get("/ready")
def ready():
    try:
        with conn() as c:
            n = c.execute("SELECT count(*) FROM members").fetchone()[0]
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="not_ready")
    return {"service": SERVICE_ID, "variant": VARIANT, "members_seeded": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        "<title>Lab Member Portal</title></head><body>"
        "<h1>Lab Member Portal（架空の会員サービス）</h1>"
        "<p>教材用の架空サービスです。実在のサービスとは関係ありません。</p>"
        "</body></html>"
    )


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    token = bearer(authorization)
    if token is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    with conn() as c:
        row = c.execute(
            "SELECT m.member_id, m.display_name, m.plan FROM member_sessions s "
            "JOIN members m ON m.member_id = s.member_id "
            "WHERE s.token = %s AND s.revoked_at IS NULL",
            (token,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"member_id": row[0], "display_name": row[1], "plan": row[2]}
