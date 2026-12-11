-- 学習・検証用の脆弱構成DB初期化スクリプト（main ブランチ）
-- すべて架空のサンプルデータ（実在の人物・組合・資格情報とは無関係）

-- 後付けの転送サービス用アプリロール。
-- アンチパターン：本体の会員DBと同じデータベースに相乗りし、
-- 全テーブルへの過大な権限を与えてしまっている。
CREATE ROLE transfer_app WITH LOGIN PASSWORD 'transfer_app_insecure_pass';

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
-- 後付けの転送サービスからは本来到達できてはならないが、同じDB・同一ロールから参照できてしまう。
-- 組合が付与し利用者が変更できない資格情報という設定。DB の共有・本体の表への相乗り・
-- 共通形式の値・平文保存は、いずれも教材用の仮定（main の平文保存はアンチパターン）。
CREATE TABLE member_credentials (
    id SERIAL PRIMARY KEY,
    login_id VARCHAR(32) NOT NULL,
    display_name VARCHAR(64) NOT NULL,
    assigned_password VARCHAR(128) NOT NULL,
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

INSERT INTO member_credentials (login_id, display_name, assigned_password, member_kind, registered_on) VALUES
('member_01', '山田 太郎', 'Init-Pass-0001', 'regular', '2024-04-01'),
('member_02', '佐藤 花子', 'Init-Pass-0002', 'regular', '2024-05-12'),
('member_03', '鈴木 一郎', 'Init-Pass-0003', 'associate', '2024-06-20'),
('member_04', '高橋 美咲', 'Init-Pass-0004', 'regular', '2024-07-03'),
('member_05', '田中 健太', 'Init-Pass-0005', 'regular', '2024-08-15'),
('member_06', '伊藤 裕子', 'Init-Pass-0006', 'associate', '2024-09-27'),
('member_07', '渡辺 誠',   'Init-Pass-0007', 'regular', '2024-10-09'),
('member_08', '中村 彩',   'Init-Pass-0008', 'regular', '2024-11-18'),
('member_09', '小林 翔',   'Init-Pass-0009', 'associate', '2024-12-01'),
('member_10', '加藤 直美', 'Init-Pass-0010', 'regular', '2025-01-23');

-- アンチパターン：後付けの転送サービス用ロールに全テーブルの全権限を付与してしまっている
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO transfer_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO transfer_app;
