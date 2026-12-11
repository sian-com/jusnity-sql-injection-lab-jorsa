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
-- 修正：組合付与の資格情報は平文ではなくハッシュ化して保存する（教材用の仮定）。
-- かつ後付けの転送サービス用ロールからは参照権限を与えない。
CREATE TABLE member_credentials (
    id SERIAL PRIMARY KEY,
    login_id VARCHAR(32) NOT NULL,
    display_name VARCHAR(64) NOT NULL,
    assigned_password_hash CHAR(64) NOT NULL,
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

-- assigned_password_hash は 'Init-Pass-00NN' を SHA-256 でハッシュ化した値（平文は保存しない）
INSERT INTO member_credentials (login_id, display_name, assigned_password_hash, member_kind, registered_on) VALUES
('member_01', '山田 太郎', '6983cadd5c2a4fbc48410bb2f6b577fee4e0a6a0497e9b9e8bc8ea32f0f13ff6', 'regular', '2024-04-01'),
('member_02', '佐藤 花子', '0135c11ac6d5bcee5bceab8e54f3b2f0ef1b374904e5bd3e875dbd4ead25ba58', 'regular', '2024-05-12'),
('member_03', '鈴木 一郎', 'd7389fe116bf5a9cd380c7974f76ec6dd7be72e39032a7f207f8d91f16c5d20c', 'associate', '2024-06-20'),
('member_04', '高橋 美咲', '7fc5ae2282f145df09ec070f2daeef0e3a5edfbb8b29da884791db87c2a6114d', 'regular', '2024-07-03'),
('member_05', '田中 健太', 'aacf0cc5a8c0d46d1ba01e7dfdeba6d06190bdfdc0a119c4f6576ab9a9156217', 'regular', '2024-08-15'),
('member_06', '伊藤 裕子', '53b07694f795a709056e074c6bb5841237edd7794ead85fcebfffd366ff22057', 'associate', '2024-09-27'),
('member_07', '渡辺 誠',   'c4041ad287a3243788379d4abce62b511bfac03633a24c42b1187915aae48276', 'regular', '2024-10-09'),
('member_08', '中村 彩',   '8e4ba7515988e1e1375a50f6b5d5bea98ef75f5fa1c3b2dd42409de6d34bfa58', 'regular', '2024-11-18'),
('member_09', '小林 翔',   'da79c5f2ffe61b9f839245b17b2ed77f99db6e2b58808eb51f970c52d2f33723', 'associate', '2024-12-01'),
('member_10', '加藤 直美', '7907ce39f6a6f14c2c2c61e39dc2cfbddbdc2479c0aa4d16183b171a2280dbf2', 'regular', '2025-01-23');

-- 修正：最小権限。転送ファイル表の SELECT だけを与え、会員資格情報表には触れさせない。
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM transfer_readonly;
GRANT USAGE ON SCHEMA public TO transfer_readonly;
GRANT SELECT ON transfer_files TO transfer_readonly;
-- member_credentials への権限は一切与えない（参照も更新も不可）。
