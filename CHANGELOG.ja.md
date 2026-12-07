# Changelog

> [English](CHANGELOG.md) | **日本語**

このファイルの形式は [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) に従います。

## [Unreleased]

## [0.1.1] - 2026-12-07

### Added

- オンデマンド遅延フェッチ FUSE マウント（`dfs mount --lazy` / `dfscli mount --lazy`）を追加（メタデータのみで即座にマウントし、メモリ＋ディスクの 2 段 LRU キャッシュ・Singleflight 重複排除・適応的シーケンシャル先読み・書き込み時の CoW オーバーレイ＋Copy-up＋差分マニフェスト push に対応）
- `dfs` 統合 CLI と `dfscli` の両方に `--cache-size`（`512M`, `2G`, `0`=無制限等）・`--cache-dir`・`--prefetch` オプションを追加（`dfs mount` での `--allow-other` / `--debug` / `--backend` 転送にも対応）
- 送信側の自動変更監視＆デバウンス付き自動 push（`dfs push --watch` / `dfscli sync --watch`、`--poll` / `--debounce` 指定可）を追加
- 複数ワーカー向けの並列書き戻しトークン一括発行（`dfs share --workers N` / `dfscli share --workers N`）と出力一括回収（`dfs collect` / `dfscli collect`）を追加
- FastCDC による可変長チャンク分割（`--chunking cdc` / `DFS_CHUNKING=cdc`）と `.dfsignore` 除外ルール（`--no-ignore` で無効化可）を追加
- 版間／ローカル差分表示（`dfs diff`）、特定ファイル・ディレクトリの版指定復元（`dfs restore`）、クライアント側復号ツリー検索（`dfs find`）を追加
- スナップショット・遅延キャッシュ・未参照ローカル OST チャンクのガベージコレクション（`dfs gc`）を追加
- 一時委譲の即時失効（`dfs revoke`）と `tree_secret`／ライター鍵のローテーション＆再暗号化 push（`dfs rotate`）を追加
- 稼働状態の継続監視（`dfs status --watch`）と Web UI での重複排除率・転送経路メトリクス表示を追加

## [0.1.0] - 2026-11-15

初回公開リリース。

### Added

- 単一書き手の署名付き委譲、追記ログ、Merkleツリーを使う分散ファイルシステム
- `dfscli` による `copy`、`sync`、`pull`、`ls`、`cat`、`archive` などのCLI
- `dfssvc` によるL2名簿とL3チャンクストアのローカル運用
- ChaCha20-Poly1305によるチャンク暗号化、Zstandard圧縮、内容アドレス型の重複排除
- FUSE / macFUSE / FUSE-Tマウント
- DNSSEC・TOFUによるroot公開鍵の配布、検証済みロケータ、読み取り複製
- ICE、libp2p QUIC、Direct-firstリレーによるNAT越え
- 読み取り専用招待、出力専用一時鍵、Web UI
- PAR2付きarchive、BitTorrentメタデータ、`zstd:chunked` archive
- macOS、Linux、Windows向けのCIとリリースビルド

### Security

- Ed25519署名によるroot・委譲・ログ・archive descriptorの検証
- パストラバーサル、シンボリックリンク脱出、危険なarchive memberの拒否
- 新規リモート向けのバージョン付き`scrypt-v1` KDF
- KDF識別子を持たない既存リモート・招待・archiveの互換読み込み
- 委譲エポック切替中の履歴保持と複製検証
- Web UIのトークン認証、セッションCookie、試行回数制限

### Known limitations

- 独立した第三者セキュリティ監査は未実施
- 書き込みは単一ライターを前提とし、マルチマスター書き込みには対応しない
- 招待トークンは`tree_secret`を含むBearer資格情報として厳重に管理する必要がある
- 公開L2/L3を直接インターネットへ置く場合は、防火壁、レート制限、容量制限が必要

[Unreleased]: https://github.com/yashiki2005/dfs/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/yashiki2005/dfs/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/yashiki2005/dfs/releases/tag/v0.1.0
