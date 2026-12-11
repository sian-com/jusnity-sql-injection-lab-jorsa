import os

import psycopg
from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse

app = FastAPI(title="Transfer Portal Lookup API (Vulnerable Lab)")

# 教材用の固定DSN（架空の脆弱環境）。実データ・実資格情報は投入しないこと。
DB_DSN = os.environ.get(
    "DATABASE_URL",
    "postgresql://transfer_app:transfer_app_insecure_pass@db:5432/portal_db",
)

# このラボ固有のヘルス識別子（別サービスが同ポートに居ないかの判定に使う）
HEALTH_ID = "jusnity-transfer-portal-lab"


@app.get("/health")
def health():
    return {"status": "ok", "service": HEALTH_ID, "mode": "vulnerable"}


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
            "mode": "vulnerable",
            "files_seeded": n,
        }
    except Exception:
        return JSONResponse(
            status_code=503, content={"status": "not_ready", "service": HEALTH_ID}
        )


@app.get("/api/v1/transfer/lookup")
def lookup_transfer(ref_code: str = Query(..., description="転送ファイルの受付コード")):
    """
    後付けの大容量ファイル転送サービスの脆弱な実装を再現したサンプル。
    1) 利用者入力を文字列結合してSQL文を組み立てている（SQLインジェクション）
    2) DBエラー詳細をレスポンスにそのまま返している
    3) 接続ロールが本体の会員資格情報表まで到達できる（相乗り構成）
    """
    sql = (
        "SELECT ref_code, owner_login, file_name, recipient, size_label "
        f"FROM transfer_files WHERE ref_code = '{ref_code}'"
    )
    try:
        with psycopg.connect(DB_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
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
    except Exception as exc:
        # アンチパターン：エラーメッセージとSQL文の情報を外部に返す
        return JSONResponse(
            status_code=500,
            content={"error": "sql_error", "detail": str(exc)},
        )
