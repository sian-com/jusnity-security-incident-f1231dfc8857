-- 教材用の架空データベース（実在の人物・会社・サービスとは関係ありません）
-- solution ブランチ：分析ツール用のロールは「閲覧のみ」かつ、集計・仮名のビューだけを読める

CREATE SCHEMA ext;
CREATE EXTENSION pgcrypto SCHEMA ext;

-- ===== 業務データ（会員向けサービス） =====
CREATE TABLE members (
    member_id    integer PRIMARY KEY,
    display_name text NOT NULL,
    email        text NOT NULL,
    phone        text NOT NULL,
    address      text NOT NULL,
    birth_date   date NOT NULL,
    employer     text NOT NULL,
    plan         text NOT NULL,
    created_at   timestamptz NOT NULL
);

CREATE TABLE member_sessions (
    token      text PRIMARY KEY,
    member_id  integer NOT NULL REFERENCES members(member_id),
    issued_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE TABLE portfolio_works (
    work_id       integer PRIMARY KEY,
    member_id     integer NOT NULL REFERENCES members(member_id),
    title         text NOT NULL,
    view_password text NOT NULL
);

CREATE TABLE inquiries (
    inquiry_id   integer PRIMARY KEY,
    contact_name text NOT NULL,
    email        text NOT NULL,
    phone        text NOT NULL,
    body         text NOT NULL,
    is_member    boolean NOT NULL,
    created_at   timestamptz NOT NULL
);

INSERT INTO members VALUES
 (1, '山田 太郎', 'taro.yamada@example.invalid',   '090-0000-0011', '東京都サンプル区1-1-1', '1990-04-12', 'サンプル制作株式会社',   'pro',  '2026-07-03 10:00:00+09'),
 (2, '佐藤 花子', 'hanako.sato@example.invalid',   '090-0000-0012', '東京都サンプル区2-2-2', '1992-08-30', 'デモ編集合同会社',       'free', '2026-07-21 11:30:00+09'),
 (3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0013', '東京都サンプル区3-3-3', '1988-01-05', 'サンプル制作株式会社',   'pro',  '2026-08-02 09:15:00+09'),
 (4, '高橋 美咲', 'misaki.takahashi@example.invalid', '090-0000-0014', '東京都サンプル区4-4-4', '1995-12-24', '個人事業（架空）',  'free', '2026-08-15 18:40:00+09'),
 (5, '田中 健太', 'kenta.tanaka@example.invalid',  '090-0000-0015', '東京都サンプル区5-5-5', '1993-06-18', 'デモ映像ラボ株式会社',   'pro',  '2026-08-28 13:05:00+09'),
 (6, '伊藤 彩',   'aya.ito@example.invalid',       '090-0000-0016', '東京都サンプル区6-6-6', '1997-03-09', '個人事業（架空）',       'free', '2026-09-10 16:20:00+09');

INSERT INTO member_sessions (token, member_id) VALUES
 ('tok_member_demo_001', 1),
 ('tok_member_demo_002', 2),
 ('tok_member_demo_003', 3);

INSERT INTO portfolio_works VALUES
 (101, 1, 'サンプル作品A（限定公開）', 'view-pass-demo-101'),
 (102, 3, 'サンプル作品B（限定公開）', 'view-pass-demo-102');

INSERT INTO inquiries VALUES
 (501, '渡辺 次郎', 'jiro.watanabe@example.invalid', '090-0000-0021', '法人向けプランについて知りたい（架空）', false, '2026-09-01 10:00:00+09'),
 (502, '山田 太郎', 'taro.yamada@example.invalid',   '090-0000-0011', '請求書の宛名変更（架空）',             true,  '2026-09-12 15:00:00+09');

-- ===== 社内向け分析ツールのアカウント・セッション・監査記録 =====
CREATE SCHEMA tool;

CREATE TABLE tool.analytics_users (
    username      text PRIMARY KEY,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('viewer', 'admin')),
    created_by    text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    disabled      boolean NOT NULL DEFAULT false
);

CREATE TABLE tool.analytics_sessions (
    token      text PRIMARY KEY,
    username   text NOT NULL REFERENCES tool.analytics_users(username),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tool.audit_events (
    event_id    bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor       text,
    action      text NOT NULL,
    target      text,
    decision    text NOT NULL,
    detail      text
);

INSERT INTO tool.analytics_users (username, password_hash, role, created_by) VALUES
 ('lab_admin',   ext.crypt('demo-admin-pass-change-me',   ext.gen_salt('bf', 8)), 'admin',  'initial_setup'),
 ('lab_analyst', ext.crypt('demo-analyst-pass-change-me', ext.gen_salt('bf', 8)), 'viewer', 'lab_admin');

-- ===== ロール =====
CREATE ROLE lab_portal_app   LOGIN PASSWORD 'demo_portal_pass_change_me';
CREATE ROLE lab_tool_meta    LOGIN PASSWORD 'demo_tool_meta_pass_change_me';
CREATE ROLE lab_analytics_ro LOGIN PASSWORD 'demo_analytics_ro_pass_change_me';

-- public スキーマと一時テーブル作成権限は既定で全ロールが使える。必要なロールだけに渡し直す
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE lab_portal FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_portal_app;

-- 会員向けポータル
GRANT SELECT ON members, member_sessions TO lab_portal_app;

-- 分析ツール自身のデータ（監査記録は書き込みだけ。読み取り・改変・削除はできない）
GRANT USAGE ON SCHEMA ext, tool TO lab_tool_meta;
GRANT SELECT, INSERT ON tool.analytics_users, tool.analytics_sessions TO lab_tool_meta;
GRANT INSERT ON tool.audit_events TO lab_tool_meta;
GRANT USAGE ON SEQUENCE tool.audit_events_event_id_seq TO lab_tool_meta;

-- 分析ツールから業務データへの接続：生のテーブルには一切触れさせず、
-- 集計用ビューと仮名の区分ビューだけを読めるようにする（ビューの所有者は postgres）。
CREATE SCHEMA analytics;
CREATE VIEW analytics.monthly_signups AS
    SELECT to_char(created_at, 'YYYY-MM') AS month, count(*)::int AS signups
    FROM public.members GROUP BY 1;
CREATE VIEW analytics.member_segments AS
    SELECT member_id, plan, to_char(created_at, 'YYYY-MM') AS signup_month
    FROM public.members;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_analytics_ro;
GRANT USAGE ON SCHEMA analytics TO lab_analytics_ro;
GRANT SELECT ON analytics.monthly_signups, analytics.member_segments TO lab_analytics_ro;
-- 閲覧のみ：既定で読み取り専用のトランザクションにする（権限でも書き込みは渡していない）
ALTER ROLE lab_analytics_ro SET default_transaction_read_only = on;
