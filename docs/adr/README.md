# 設計判断の記録 (ADR)

sbomops で下した設計上の判断を、1 件 1 ファイルで残す。コードや README を読めば「何をしているか」は分かるが、
「なぜそうしたか」「何を捨てたか」は残らないので、それをここに書く。

## いつ書くか

次のどれかに当たる変更をするときは、同じコミットで ADR を足す (または既存の ADR を置き換える)。

- 依存・外部コマンド (syft / trivy など)・外部サービス (KEV / EPSS / GitHub など) を足す、外す、替える、入れ方を変える
- 運用の形 (分割スキャン・状態 DB・通知の再送と解消・受容リスト・低負荷) を変える
- Python 版と Go 版の関係 (どちらが基準か、`spec/` で何を揃えるか) を変える
- 状態 DB のスキーマ、検出の同一性 (key)、通知の文言・並びの方針を変える
- 秘密情報や AI による評価に渡すものの扱いを変える
- 対応する OS・ディストリ・Python / Go の版の範囲、コンテナでの動かし方を変える
- 既定値のうち、運用に効くもの (更新の間隔・上限など) を理由があって変える
- あとから「なぜこうなっているのか」と聞かれそうな、他の案と比べて選んだもの

迷ったら書く。数行で足りる。ADR は仕様を説明する文書なので、Python 版・Go 版のどちらか一方だけの話でも書いてよい。

## 書き方

1. [template.md](template.md) を `NNNN-短い名前.md` に写す (番号は 4 桁の連番。欠番にしない)
2. 状態は `提案` → `採用`。後で覆すときは元の ADR を消さずに状態を `廃止 (NNNN で置き換え)` にし、新しい ADR を足す
3. 採用した ADR の本文は書き換えない (誤字と、置き換えの注記だけは直してよい)
4. 下の一覧に 1 行足す

あとから過去の判断を書き起こしたものは、日付の横に「(遡って記録)」と付ける。

## 一覧

| 番号 | 題 | 状態 |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | 設計判断を ADR として残す | 採用 |
| [0002](0002-split-scan-state-db-notify-until-fixed.md) | syft + trivy で単位ごとに分割スキャンし、状態 DB で解消まで追う | 採用 |
| [0003](0003-python-and-go-implementations-synced-by-spec.md) | Python 版と Go 版の 2 実装を持ち、spec/ の共通データで揃える | 採用 |
| [0004](0004-syft-trivy-installed-by-package-manager.md) | syft / trivy は事前に apt / dnf で入れ、install.sh では入れない | 採用 |
| [0005](0005-os-packages-scan-copied-package-db.md) | os-packages はパッケージ DB だけを写してスキャンする | 採用 |
| [0006](0006-container-with-host-root.md) | コンテナ版はホストの / を読み取り専用でマウントし、host_root で読み替える | 採用 |
| [0007](0007-daily-refresh-of-vulnerability-data.md) | 脆弱性の情報 (trivy DB・KEV・EPSS) を日次で必ず更新する | 採用 |
| [0008](0008-versions-in-notification.md) | 通知に sbomops・syft・trivy・脆弱性 DB の版を載せる | 採用 |
| [0009](0009-no-error-detail-in-notification.md) | 通知にエラーの詳細を載せず、ログにだけ残す | 採用 |
| [0010](0010-assessment.md) | 起動経路と評価結果の読み込みを保護する | 採用 |
| [0011](0011-targets.md) | 保存名が重複した対象の更新を止める | 採用 |
| [0012](0012-slack.md) | Slack に表示した検出だけを通知済みにする | 採用 |
| [0013](0013-feeds.md) | KEV と EPSS の保存前に検証し、代替利用に期限を設ける | 採用 |
| [0014](0014-small-fixture-for-ci-container-smoke.md) | CI のコンテナの smoke は小さな試験データで比べ、2 実装とイメージの確認は残す | 採用 |
| [0015](0015-hash-suffix-for-ambiguous-unit-names.md) | 区別できなくなる単位名には、元の名前のハッシュを付ける | 採用 |
| [0016](0016-sbom-source.md) | SBOM の生成元をスキャン成功時に記録する | 採用 |
| [0017](0017-summarize-timings-in-notification.md) | 通知の調査時間は全体の 1 行にまとめ、失敗した対象だけを個別に出す | 採用 |
| [0018](0018-utc-internally-jst-in-slack.md) | 内部の時刻は UTC だけで扱い、Slack の通知にだけ日本時間を併記する | 採用 |
| [0019](0019-notify-new-release-only.md) | sbomops の新しいリリースは知らせるだけにし、自動では更新しない | 採用 |
| [0020](0020-markdown-report-from-saved-state.md) | SBOM と検出の一覧は、保存済みの結果から Markdown で標準出力に出す | 採用 |
| [0021](0021-heartbeat-to-external-monitor.md) | run の完了を外の死活監視に ping し、止まったことは監視側に知らせてもらう | 採用 |
| [0022](0022-notify-when-empty-by-default.md) | 何もない日も「通知対象なし」を送るのを既定にする | 採用 |
| [0023](0023-strict-enabled-for-external-send.md) | 外へ送るかを決める `enabled` は真偽値だけを受け付ける | 提案 |
| [0024](0024-tool-cache-excludes-and-global-exclude.md) | ツールが取り直す置き場を既定で外し、除外の書き方を揃える | 提案 |
