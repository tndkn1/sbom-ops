# 日次の流れのシナリオ

偽の syft / trivy (`spec/fake/`) を使って `run` を繰り返し、通知の中身を確かめる。
Python 版は `tests/test_spec.py`、Go 版は `go/internal/sbomops/spec_test.go` が同じファイルを実行する。

- `base_config` (`_base.json`) に各シナリオの `config` を重ねる。`policy` は `notify.policy` に重ねる
- 文字列中の `{dir}` は一時ディレクトリ、`{dirname}` はその単位名用の形 (`safe_name(dir.strip("/"))`)、`{fake}` は偽ツールのディレクトリ、`{today+N}` / `{today-N}` は日付に置き換える
- `env` (`{名前: 値}`) は、シナリオのあいだ環境変数に足す (heartbeat の URL など)
- `files` (`{相対パス: 中身}`) と `dirs` (`[相対パス]`) は、設定を読む前に一時ディレクトリの下に作る
- steps:
  - `{"set_version": "1.0"}` 偽 syft が SBOM に書く example パッケージの版 (1.0 なら脆弱、1.1 なら解消)
  - `{"write_accepted": "..."}` 受容リスト (`notify.suppress_file`) を書く
  - `{"rename": ["g/app_x", "g/app:x"]}` 一時ディレクトリの下で名前を変更する
  - `{"mkdir": ["g/one", ...]}` 一時ディレクトリの下にディレクトリを作る
  - `{"fail": ["syft", "trivy-db", "trivy-match"]}` 以後の偽ツールを失敗させる (`[]` で戻す)。標準エラーに秘密に見える文 (`DUMMY...`) を出す
  - `{"age_notifications": N}` 通知済みの検出を N 日前に通知したことにする
  - `{"run": {"force": bool, "no_scan": bool}, "expect": {...}}`
    - `rc` 終了コード / `sent` 通知を送ったか
    - `items` 通知した [vuln_id, new|remind] (順序どおり) / `resolved` 解消として報告した vuln_id
    - `skipped` 調査対象外 [名前, 理由] のうち含まれるべきもの / `skipped_exact` 調査対象外の全体
    - `warnings_contain` 警告に含まれるべき文字列 / `warnings` 警告の全体
    - `failed` ジョブ失敗の文
    - `host` 通知のホスト名 / `locations` 通知した検出の場所 (items と同じ順)
    - `meta` 状態 DB の meta の値 (`{"os_fingerprint": "..."}`)。`"!?-?"` は「?-? でない」
    - `sbom_dirs` 状態 DB の単位が使う SBOM の保存先の数 (単位どうしで上書きし合わないこと)
    - `timings` 対象ごとの {unit, syft: ok|failed|null, syft_skip_prefix, trivy: ok|failed|null}。`[]` は載せないこと
    - `log` 実行ログに含まれるべき正規表現 (Python と Go の両方で使える書き方にする)
    - `heartbeat` heartbeat に送ったものの全体 (`"ok"` は `<URL>`、`"fail"` は `<URL>/fail`)。`[]` は送らないこと
    - `versions` 通知に載せた版の全体。sbomops 自身の行は実装ごとに違うので `sbomops: *` と書く。`[]` は載せないこと
- どのシナリオでも、Slack のペイロードに `DUMMY` が含まれないことを確かめる (エラーの詳細を通知に載せない)
