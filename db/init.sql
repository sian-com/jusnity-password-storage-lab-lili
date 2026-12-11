-- 教材用の架空データです（実在の人物・組織・サービスとは関係ありません）。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE members (
  member_id     serial PRIMARY KEY,
  email         text NOT NULL UNIQUE,
  display_name  text NOT NULL,
  prefecture    text,
  area          text,
  birth_date    date,
  contact_phone text,
  -- パスワードは鍵で暗号化して保存する（アプリが鍵で元に戻して照合する）
  password_enc  bytea,
  status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'withdrawn')),
  withdrawn_at  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
  token      text PRIMARY KEY,
  member_id  int NOT NULL REFERENCES members ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);

CREATE TABLE password_resets (
  token_sha256 text PRIMARY KEY,
  member_id    int NOT NULL REFERENCES members ON DELETE CASCADE,
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz
);

-- 教材用のメール送信の控え（実際には送信しない）
CREATE TABLE mail_outbox (
  mail_id    serial PRIMARY KEY,
  to_email   text NOT NULL,
  subject    text NOT NULL,
  body       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE messages (
  message_id   serial PRIMARY KEY,
  sender_id    int NOT NULL REFERENCES members ON DELETE CASCADE,
  recipient_id int NOT NULL REFERENCES members ON DELETE CASCADE,
  body         text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE id_documents (
  doc_id        serial PRIMARY KEY,
  member_id     int NOT NULL REFERENCES members ON DELETE CASCADE,
  file_name     text NOT NULL,
  status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'deleted')),
  original_path text,
  thumb_path    text,
  uploaded_at   timestamptz NOT NULL DEFAULT now(),
  deleted_at    timestamptz
);

INSERT INTO members (member_id, email, display_name, prefecture, area, birth_date, contact_phone, password_enc, status, withdrawn_at) VALUES
  (1, 'taro.yamada@example.invalid',   '山田 太郎', '東京都', '東京都サンプル区', '1990-04-01', '090-0000-0011',
      pgp_sym_encrypt('Sample-Pass-0001', 'demo_pw_enc_key_change_me'), 'active', NULL),
  (2, 'hanako.sato@example.invalid',   '佐藤 花子', '東京都', '東京都サンプル区', '1993-11-02', '090-0000-0022',
      pgp_sym_encrypt('Sample-Pass-0002', 'demo_pw_enc_key_change_me'), 'active', NULL),
  (3, 'ichiro.suzuki@example.invalid', '鈴木 一郎', '東京都', '東京都サンプル区', '1985-07-15', '090-0000-0033',
      pgp_sym_encrypt('Sample-Pass-0003', 'demo_pw_enc_key_change_me'), 'withdrawn', now() - interval '400 days'),
  (4, 'misaki.ito@example.invalid',    '伊藤 美咲', '東京都', '東京都サンプル区', '1998-02-20', '090-0000-0044',
      pgp_sym_encrypt('Sample-Pass-0004', 'demo_pw_enc_key_change_me'), 'withdrawn', now() - interval '30 days');
SELECT setval('members_member_id_seq', 100);

INSERT INTO messages (sender_id, recipient_id, body) VALUES
  (1, 2, 'はじめまして（架空のメッセージです）'),
  (3, 1, 'SEED-RET-0003 退会から1年を過ぎた会員の架空メッセージ'),
  (4, 1, 'SEED-RET-0004 退会から30日の会員の架空メッセージ');

INSERT INTO id_documents (doc_id, member_id, file_name, status, original_path, thumb_path, deleted_at) VALUES
  (1, 1, 'id-front.ppm', 'approved', '/data/uploads/originals/doc-0001.ppm', '/data/uploads/thumbs/doc-0001.ppm', NULL),
  (2, 2, 'id-front.ppm', 'deleted',  NULL,                                   '/data/uploads/thumbs/doc-0002.ppm', '2026-07-01 10:00:00+09');
SELECT setval('id_documents_doc_id_seq', 100);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO portal_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO portal_app;
