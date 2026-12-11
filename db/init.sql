-- 多層修正済みの構成DB初期化スクリプト（solution ブランチ）
-- すべて架空のサンプルデータ（実在の人物・組合・資格情報とは無関係）

-- 修正：後付けの転送サービス用ロールは、転送ファイル表の参照だけができる
-- 最小権限の読み取り専用ロールにする（非スーパーユーザー）。
CREATE ROLE transfer_readonly WITH LOGIN PASSWORD 'transfer_readonly_pass';

-- 転送サービスが扱う転送ファイルのメタ情報（架空10件）
CREATE TABLE transfer_files (
    id SERIAL PRIMARY KEY,
    ref_code VARCHAR(16) NOT NULL,
    owner_login VARCHAR(32) NOT NULL,
    file_name VARCHAR(128) NOT NULL,
    recipient VARCHAR(64) NOT NULL,
    size_label VARCHAR(32) NOT NULL
);

-- 本体サイト側の会員資格情報表。
-- 修正：組合付与の資格情報は平文ではなく、ソルト付きの遅いハッシュ（bcrypt, cost=12）で保存する。
-- SHA-256 などの高速ハッシュをソルトなしで使うと総当たりで逆算されやすいため使わない。
-- かつ後付けの転送サービス用ロールからは一切の権限を与えない。
-- （DB の共有・本体の表への相乗りは教材用の仮定。実運用では漏洩した資格情報は再発行が前提）
CREATE TABLE member_credentials (
    id SERIAL PRIMARY KEY,
    login_id VARCHAR(32) NOT NULL,
    display_name VARCHAR(64) NOT NULL,
    assigned_password_hash VARCHAR(255) NOT NULL,
    member_kind VARCHAR(32) NOT NULL,
    registered_on DATE NOT NULL
);

INSERT INTO transfer_files (ref_code, owner_login, file_name, recipient, size_label) VALUES
('TRF-000001', 'member_01', '2026年度_調達仕様書.zip',   '東京都サンプル区 調達窓口',  '820 MB'),
('TRF-000002', 'member_02', '車両図面_改訂版.zip',         '大阪府テスト市 設計室',       '1.4 GB'),
('TRF-000003', 'member_03', '輸出書類_英訳セット.zip',     '愛知県ダミー区 貿易課',       '540 MB'),
('TRF-000004', 'member_04', '保守点検記録_2026Q1.zip',     '福岡県仮置区 保守部',         '980 MB'),
('TRF-000005', 'member_05', '部品表_サンプル.zip',         '北海道見本市 購買課',         '310 MB'),
('TRF-000006', 'member_06', '検収報告_写真付き.zip',       '宮城県例題区 検収係',         '2.1 GB'),
('TRF-000007', 'member_07', '契約書ドラフト_v3.zip',       '広島県検証市 法務課',         '260 MB'),
('TRF-000008', 'member_08', '研修資料_配布用.zip',         '神奈川県模擬区 教育課',       '770 MB'),
('TRF-000009', 'member_09', '安全マニュアル_更新.zip',     '京都府教材区 安全衛生室',     '430 MB'),
('TRF-000010', 'member_10', '月次レポート_サンプル.zip',   '埼玉県演習市 管理課',         '150 MB');

-- assigned_password_hash は bcrypt（$2b$, cost=12, 行ごとに異なるソルト）の値。平文は保存しない。
INSERT INTO member_credentials (login_id, display_name, assigned_password_hash, member_kind, registered_on) VALUES
('member_01', '山田 太郎', '$2b$12$bItuG3sxDSnvpWwfySxqZeghGWzFR9rw/4jXmI2YrmpmoQlXJcIsS', 'regular', '2024-04-01'),
('member_02', '佐藤 花子', '$2b$12$MWryeHb5o6VD2Esd6xfrs.i5C1qAffIhVN78RdPaZjqvSTrZyQVCy', 'regular', '2024-05-12'),
('member_03', '鈴木 一郎', '$2b$12$upm63vvmJmkWzlMnlq2gU.iYktQCN4Ir7K1v8rJMyc07L2uYIG./G', 'associate', '2024-06-20'),
('member_04', '高橋 美咲', '$2b$12$GVZEgDMtcHCLo2FNGZj6V.0JJGlWBPyPqTT.Q6PbxJIW.dOWHWwyy', 'regular', '2024-07-03'),
('member_05', '田中 健太', '$2b$12$GCj46ZZLmdbo5tkjnQVFquoqebSfNqaDoevbR7xHIj5WRGzqUgynq', 'regular', '2024-08-15'),
('member_06', '伊藤 裕子', '$2b$12$ZLOLPA.JPV4iJ96BLDH38.TbzvqmGBzzf21R89bQ7tVi4ZVbe6dL6', 'associate', '2024-09-27'),
('member_07', '渡辺 誠',   '$2b$12$huEPmpz1p14KlVt.swETteG9c8SqCvD/qyofmkuy6GPPwV2W4gMt.', 'regular', '2024-10-09'),
('member_08', '中村 彩',   '$2b$12$YqK./VO9nTrEUB25aLcR6eHJ0C.uopYX0R4/2ge5ejLg87OzDqOo6', 'regular', '2024-11-18'),
('member_09', '小林 翔',   '$2b$12$HEr6NEOSN3.r5OouLONaK.g01iDdQGfA7dtTxDrm.2gdeIcp8bdB6', 'associate', '2024-12-01'),
('member_10', '加藤 直美', '$2b$12$Wei8V6M5zyuf8IsQUqUWNef6m7QLlY2F3IFA01gQacEwGiwSrKjjG', 'regular', '2025-01-23');

-- 修正：最小権限。
-- PUBLIC（全ロール）が既定で持つ DB への接続・一時表作成と、public スキーマへの作成権限を外す。
REVOKE ALL ON DATABASE portal_db FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM transfer_readonly;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM transfer_readonly;
GRANT CONNECT ON DATABASE portal_db TO transfer_readonly;
GRANT USAGE ON SCHEMA public TO transfer_readonly;
-- 転送ファイル表は、API が返す列の SELECT だけを列単位で与える（INSERT/UPDATE/DELETE/TRUNCATE なし）。
GRANT SELECT (ref_code, owner_login, file_name, recipient, size_label) ON transfer_files TO transfer_readonly;
-- member_credentials への権限は一切与えない（参照も更新も不可）。
