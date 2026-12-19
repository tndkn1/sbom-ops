# sbomops

Python 版 (`sbomops/`) と Go 版 (`go/`) の 2 実装がある。**仕様 (振る舞い・設定・通知の形・状態 DB) は両方で同じに保つ。**

- 振る舞いを変える変更は、両方の実装と `spec/` (共通テストデータ) を同じコミットで直す。手順は `spec/README.md`
- 基準は Python 版。Python 版を直したら `python3 spec/gen.py` で期待値を作り直し、Go 版を合わせる
- 既定値・スキーマを変えたら `cp spec/defaults.json spec/schema.sql go/internal/sbomops/`
- テスト: `python3 -m unittest discover -s tests -t .` と `cd go && go test ./...` (両方通すこと)
- 通知の文言・記号・並びも仕様の一部 (Slack のペイロードはバイト単位で比較している)
- 設計上の判断 (依存・外部コマンドの追加や入れ方の変更、運用の形、2 実装の関係、状態 DB・検出の key、対応環境など) は
  `docs/adr/` に ADR を同じコミットで足す。書く場面と書き方は `docs/adr/README.md`。採用済みの ADR は書き換えず、新しい ADR で置き換える
