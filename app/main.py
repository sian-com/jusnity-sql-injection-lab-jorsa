import logging
import os
import re

import psycopg
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

# 修正：API の説明ページ（/docs・/redoc・/openapi.json）は公開しない。
app = FastAPI(
    title="Transfer Portal Lookup API (Fixed Lab)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
logger = logging.getLogger("transfer_lookup")

# 修正：最小権限の読み取り専用ロールで接続する。
DB_DSN = os.environ.get(
    "DATABASE_URL",
    "postgresql://transfer_readonly:transfer_readonly_pass@db:5432/portal_db",
)

# このラボ固有のヘルス識別子（別サービスが同ポートに居ないかの判定に使う）
HEALTH_ID = "jusnity-transfer-portal-lab"

# 受付コードの形式（英数字とハイフンのみ）。想定外の文字は入口で弾く。
REF_CODE_RE = re.compile(r"^[A-Za-z0-9-]{1,16}$")


@app.get("/health")
def health():
    return {"status": "ok", "service": HEALTH_ID, "mode": "fixed"}


@app.get("/ready")
def ready():
    try:
        with psycopg.connect(DB_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM transfer_files")
                n = cur.fetchone()[0]
        return {
            "status": "ready",
            "service": HEALTH_ID,
            "mode": "fixed",
            "files_seeded": n,
        }
    except Exception:
        return JSONResponse(
            status_code=503, content={"status": "not_ready", "service": HEALTH_ID}
        )


@app.get("/api/v1/transfer/lookup")
def lookup_transfer(ref_code: str = Query(..., description="転送ファイルの受付コード")):
    """
    修正版：
    1) 入力値を入口で検証し、想定外の文字を含むものは 422 で拒否する
    2) プレースホルダ（パラメータ化クエリ）で受け、SQL 文を文字列結合しない
    3) DBエラーの詳細は応答に返さない
    """
    if not REF_CODE_RE.match(ref_code):
        raise HTTPException(status_code=422, detail="invalid ref_code format")
    try:
        with psycopg.connect(DB_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT ref_code, owner_login, file_name, recipient, size_label "
                    "FROM transfer_files WHERE ref_code = %s",
                    (ref_code,),
                )
                rows = cur.fetchall()
        items = [
            {
                "ref_code": r[0],
                "owner_login": r[1],
                "file_name": r[2],
                "recipient": r[3],
                "size_label": r[4],
            }
            for r in rows
        ]
        return {"count": len(items), "items": items}
    except Exception:
        # エラー詳細（SQL文・例外文字列）は外部に出さず、サーバー側のログにだけ残す
        logger.exception("transfer lookup failed")
        return JSONResponse(
            status_code=500, content={"error": "internal_error"}
        )
