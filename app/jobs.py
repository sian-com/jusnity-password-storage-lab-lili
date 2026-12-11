"""定期処理（教材では `python -m jobs daily` で手動実行する。本番なら cron などから1日1回呼ぶ想定）。"""
import json
import os
import sys

import psycopg


def daily() -> dict:
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
        sessions = conn.execute("DELETE FROM sessions WHERE expires_at < now()").rowcount
        resets = conn.execute("DELETE FROM password_resets WHERE expires_at < now()").rowcount
    return {"job": "daily", "expired_sessions_deleted": sessions, "expired_resets_deleted": resets}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] != "daily":
        print("usage: python -m jobs daily", file=sys.stderr)
        return 2
    print(json.dumps(daily(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
