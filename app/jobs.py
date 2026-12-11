"""定期処理（教材では `python -m jobs daily` で手動実行する。本番なら cron などから1日1回呼ぶ想定）。

solution で足したもの：
- 層4：退会から1年を過ぎた会員の情報（プロフィール・メッセージ・セッション・再設定の記録・書類とそのファイル・
  送信控えのメール）を消去する。1年未満の退会者と、退会日時が空の退会者（判断できないため）は消さない。
- 層2：以前の版が残した縮小画像（派生物）と、削除済みの書類のファイルを片付ける。
何度実行しても同じ結果になる（冪等）。
"""
import json
import os
import sys

import psycopg

import docstore

RETENTION = "1 year"


def purge_withdrawn(conn) -> dict:
    members = conn.execute(
        "SELECT member_id, email FROM members WHERE status = 'withdrawn' "
        "AND withdrawn_at IS NOT NULL AND withdrawn_at <= now() - %s::interval ORDER BY member_id",
        (RETENTION,),
    ).fetchall()
    purged = 0
    files = 0
    for member_id, email in members:
        docs = []
        deleted = 0
        with conn.transaction():
            docs = conn.execute(
                "SELECT doc_id, original_path, thumb_path FROM id_documents WHERE member_id = %s", (member_id,)
            ).fetchall()
            # sessions・password_resets・messages・id_documents は外部キーの ON DELETE CASCADE で一緒に消える
            deleted = conn.execute(
                "DELETE FROM members WHERE member_id = %s AND status = 'withdrawn' "
                "AND withdrawn_at IS NOT NULL AND withdrawn_at <= now() - %s::interval",
                (member_id, RETENTION),
            ).rowcount
            if deleted == 1:
                conn.execute("DELETE FROM mail_outbox WHERE to_email = %s", (email,))
        # DB コミット後にファイルを消す（DB 削除失敗時のロールバックと不整合にならないようにする）
        if deleted == 1:
            purged += 1
            for doc_id, orig, thumb in docs:
                files += docstore.remove_document_files(doc_id, orig, thumb)
    undated = conn.execute(
        "SELECT count(*) FROM members WHERE status = 'withdrawn' AND withdrawn_at IS NULL"
    ).fetchone()[0]
    return {"withdrawn_members_purged": purged, "document_files_removed": files,
            "withdrawn_without_date_kept": undated}


def daily() -> dict:
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
        sessions = conn.execute("DELETE FROM sessions WHERE expires_at < now()").rowcount
        resets = conn.execute("DELETE FROM password_resets WHERE expires_at < now()").rowcount
        result = {"job": "daily", "expired_sessions_deleted": sessions, "expired_resets_deleted": resets}
        result.update(purge_withdrawn(conn))
        result.update(docstore.purge_orphan_derivatives(conn))
    return result


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] != "daily":
        print("usage: python -m jobs daily", file=sys.stderr)
        return 2
    print(json.dumps(daily(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
