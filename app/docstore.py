"""本人確認書類のファイルの保存と削除。

- 縮小画像（派生物）は作らない。審査は元の画像で行う。
- 書類を消すときは、DB に記録されたパスと、その書類の番号から決まるすべての保存先（派生物を含む）を消す。
- 以前の版が作った縮小画像（thumbs/）は、起動時と日次処理で片付ける。
"""
import os
import pathlib

UPLOAD_ROOT = pathlib.Path(os.environ.get("LAB_UPLOAD_ROOT", "/data/uploads"))
ORIGINALS = "originals"
DERIVED_DIRS = ("thumbs",)


def original_path(doc_id: int) -> pathlib.Path:
    return UPLOAD_ROOT / ORIGINALS / f"doc-{doc_id:04d}.ppm"


def _inside_root(path: str | os.PathLike | None) -> pathlib.Path | None:
    if not path:
        return None
    p = pathlib.Path(path).resolve()
    root = UPLOAD_ROOT.resolve()
    return p if p == root or root in p.parents else None


def safe_existing_file(path: str | os.PathLike | None) -> pathlib.Path | None:
    """UPLOAD_ROOT 配下に収まる実在ファイルのみを返す（境界外パスへの逸脱を防ぐ）。"""
    p = _inside_root(path)
    return p if p is not None and p.is_file() else None


def remove_document_files(doc_id: int, *recorded_paths: str | None) -> int:
    """書類1件に関わるファイル（元の画像と派生物）をすべて消す。消した数を返す。"""
    name = f"doc-{doc_id:04d}.ppm"
    candidates = {original_path(doc_id)} | {UPLOAD_ROOT / d / name for d in DERIVED_DIRS}
    candidates |= {pathlib.Path(p) for p in recorded_paths if p}
    removed = 0
    for c in candidates:
        p = _inside_root(c)
        if p is not None and p.is_file():
            p.unlink()
            removed += 1
    return removed


def purge_orphan_derivatives(conn) -> dict:
    """残っている縮小画像と、削除済みの書類のファイルを片付ける（何度実行しても同じ結果）。"""
    removed = 0
    for d in DERIVED_DIRS:
        base = UPLOAD_ROOT / d
        if base.is_dir():
            for f in base.rglob("*"):
                if f.is_file():
                    f.unlink()
                    removed += 1
    for doc_id, orig, thumb in conn.execute(
        "SELECT doc_id, original_path, thumb_path FROM id_documents WHERE status = 'deleted'"
    ).fetchall():
        removed += remove_document_files(doc_id, orig, thumb)
    cleared = conn.execute(
        "UPDATE id_documents SET thumb_path = NULL WHERE thumb_path IS NOT NULL"
    ).rowcount
    conn.execute("UPDATE id_documents SET original_path = NULL WHERE status = 'deleted' AND original_path IS NOT NULL")
    return {"derived_files_removed": removed, "thumb_paths_cleared": cleared}
