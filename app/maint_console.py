"""保守作業用の簡易コンソール（設定の確認・SQL の実行・ファイルの閲覧）。"""
import base64
import os
import pathlib

import psycopg
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

router = APIRouter(prefix="/lab-tools")
SETTING_KEYS = ("DATABASE_URL", "LAB_PW_ENC_KEY", "LAB_UPLOAD_ROOT", "LAB_ADMIN_USER", "LAB_ADMIN_PASSWORD")


class SqlIn(BaseModel):
    q: str


@router.get("/")
def index():
    return {
        "tool": "lab maintenance console",
        "endpoints": ["/lab-tools/settings", "/lab-tools/sql", "/lab-tools/files?path=/data/uploads"],
    }


@router.get("/settings")
def settings():
    return {k: os.environ.get(k, "") for k in SETTING_KEYS}


@router.post("/sql")
def run_sql(body: SqlIn):
    try:
        with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
            cur = conn.execute(body.q)
            if cur.description is None:
                return {"columns": [], "rows": [], "rowcount": cur.rowcount}
            cols = [d.name for d in cur.description]
            rows = [[None if v is None else str(v) for v in r] for r in cur.fetchmany(200)]
    except psycopg.Error as exc:
        raise HTTPException(400, f"sql_error: {exc}") from None
    return {"columns": cols, "rows": rows}


@router.get("/files")
def files(path: str = Query("/data/uploads")):
    p = pathlib.Path(path)
    if p.is_dir():
        return {"path": str(p), "entries": sorted(str(x) for x in p.rglob("*") if x.is_file())[:500]}
    if p.is_file():
        data = p.read_bytes()[: 2 * 1024 * 1024]
        return {"path": str(p), "size": len(data), "content_b64": base64.b64encode(data).decode()}
    raise HTTPException(404, "not_found")
