# sbomops

syft と trivy を使ってホストの SBOM を作り、毎日脆弱性 DB と照合して Slack に通知するツール。
Ubuntu / Debian と RHEL 系 (RHEL 8/9、Rocky、Alma) のどちらでも動く。

- **分割スキャン**: ホスト全体を一度にスキャンせず、「OS パッケージ」「/usr/local」「各ホーム」などの単位に分ける。
  単位ごとに周期 (`every`) を変えられる。OS パッケージは数十秒で終わるので毎日、重いディレクトリは週 1 などにする。
  日々の照合は全単位の最新 SBOM に対して毎日行うので、新しい CVE はすぐに拾える
- **低負荷**: syft / trivy は `nice 19` + `ionice idle` で動かし、RSS が上限を超えたら kill して次へ進む
  (cgroup v1 の環境でも効く)。1 回の実行時間の上限 (`scan_budget`) を超えた分は翌日に回す
- **通知の調整**: 重大度の下限、修正版の有無、KEV / EPSS による例外、ベンダーが「修正しない」としたものの除外
- **パッチ適用で止まる**: 次の照合で検出が消えれば「解消」として報告し、以後は通知しない。
  `repeat: until_fixed` なら未適用のあいだ `remind_every` ごとに催促し、`once` なら初回だけ
- **ノイズの除去**: 起動していない古いカーネル、ディストリのパッケージが所有するファイル上の言語パッケージ /
  Go バイナリ (OS パッケージ側の照合で追えるため)、パッケージキャッシュ。期限付きの受容リスト
- **AI による評価 (任意)**: 通知対象を Claude Code / Codex に渡し、このホストでの優先度 (P1〜P4) と対処を通知に付ける
- **OS の更新を検知**: os-release が変わったら全単位の SBOM を作り直す。SBOM が古くなったら警告する

Python 版 (このディレクトリ) と、同じ設定・状態 DB・通知を持つ **Go 版** ([go/](go/README.md)、単一バイナリ) がある。
両者の振る舞いは [spec/](spec/README.md) の共通テストデータで同期させている。

**コンテナで動かすのがいちばん簡単** (Go 版 + syft + trivy 入りのイメージを CI が毎回作る。詳しくは [container/](container/README.md)):

```sh
docker run -d --name sbomops --restart unless-stopped \
  -v /:/host:ro -v sbomops-data:/var/lib/sbomops \
  -e TZ=Asia/Tokyo -e SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
  ghcr.io/tndkn1/sbom-ops:latest
```

## 必要なもの

- Python 3.9 以上 (標準ライブラリのみ。設定を YAML で書くなら PyYAML)
  - Ubuntu: `apt install python3-yaml`
  - RHEL 9 系: `dnf install python3-pyyaml`
  - RHEL 8 系: `dnf install python39 python39-pyyaml` (install.sh が python3.9 を自動で選ぶ)
- systemd
- **syft と trivy (事前に apt / dnf で入れておく)**。install.sh は入れず、`PATH` にないと止まる
- ホスト全体を見るには root

### syft / trivy のインストール

trivy は公式のパッケージリポジトリを登録して入れる。以後は `apt upgrade` / `dnf upgrade` で更新される。

```sh
# Ubuntu / Debian
sudo apt-get install -y wget gnupg
wget -qO - https://get.trivy.dev/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://get.trivy.dev/deb generic main" \
  | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy

# RHEL 系
sudo tee /etc/yum.repos.d/trivy.repo <<'EOF'
[trivy]
name=Trivy repository
baseurl=https://get.trivy.dev/rpm/releases/$basearch/
gpgcheck=1
enabled=1
gpgkey=https://get.trivy.dev/rpm/public.key
EOF
sudo dnf install -y trivy
```

syft には公式の apt / dnf リポジトリがないので、GitHub Releases の .deb / .rpm をパッケージとして入れる
(`X.Y.Z` は [リリース](https://github.com/anchore/syft/releases) の版。arm64 では `amd64` を `arm64` にする):

```sh
# Ubuntu / Debian
curl -fsSLO https://github.com/anchore/syft/releases/download/vX.Y.Z/syft_X.Y.Z_linux_amd64.deb
sudo apt-get install -y ./syft_X.Y.Z_linux_amd64.deb

# RHEL 系
sudo dnf install -y https://github.com/anchore/syft/releases/download/vX.Y.Z/syft_X.Y.Z_linux_amd64.rpm
```

社内ミラーや構成管理ツールで配っている場合は、それで入れてよい (`syft` と `trivy` が `PATH` にあればよい)。

## インストール

```sh
git clone git@github.com:tndkn1/sbom-ops.git && cd sbom-ops
sudo ./install.sh
sudoedit /etc/sbomops/config.yaml     # targets と notify を確認
sudoedit /etc/sbomops/secrets.env     # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
sudo sbomops test-notify              # Slack に届くか
sudo sbomops run --dry-run            # 初回スキャン。通知は送らず内容を表示 (通知済みにもしない)
sudo systemctl enable --now sbomops.timer   # 毎日 04:30
```

更新は `git pull && sudo ./install.sh` (設定は残る)。配置先:

| パス | 内容 |
|---|---|
| `/opt/sbomops/` | 本体 (syft / trivy は apt / dnf で入れたものを使う) |
| `/etc/sbomops/config.yaml` | 設定 ([例](config/sbomops.example.yaml)) |
| `/etc/sbomops/secrets.env` | Slack の Webhook URL (0600) |
| `/etc/sbomops/accepted.tsv` | 期限付きの受容リスト |
| `/var/lib/sbomops/` | SBOM、照合結果、状態 DB (`state.db`)、ログ |

### syft / trivy の更新

syft / trivy はパッケージなので、OS のパッケージと一緒に更新する。

- trivy: リポジトリを登録してあれば `apt upgrade` / `dnf upgrade` で更新される
- syft: リポジトリがないので、新しい版の .deb / .rpm を上と同じ手順で入れ直す (古い版は置き換わる)
- 現行の版と最新の版 (GitHub Releases) は毎回の `run` の開始時にログに出る (`tools: trivy: 現行 0.76.2 / 最新 0.77.0 (更新あり)`)。
  trivy の脆弱性 DB の版 (スキーマ)・作成日時・取得日時も出す (`tools: trivy DB: v2 / 作成 2026-12-15 13:08 UTC / 取得 2026-12-15 18:00 UTC`)。
  `sbomops versions` でも表示できる。コンテナは起動時にも出す。GitHub に問い合わせたくなければ `tools.check_latest: false`
- sbomops 自身も同じように最新のリリースを調べ、新しいものがあれば `最新 0.2.0 (更新あり)` と出す。自動では更新しない ([ADR 0019](docs/adr/0019-notify-new-release-only.md))
- 脆弱性 DB は毎回の実行で trivy が自動で更新するので、DB のためにバイナリを入れ直す必要はない
- 以前の install.sh が `/opt/sbomops/bin/` に置いた syft / trivy は、`./install.sh` を再実行すると削除される
  (残っているとパッケージ版より優先して使われるため)
- コンテナ版は、イメージに入っている版を使う。`docker pull ghcr.io/tndkn1/sbom-ops:latest` してから作り直す

ログ:

- 実行ログ: journald (`journalctl -u sbomops.service`) と `/var/lib/sbomops/logs/run-<日付>.log`。
  `retention.logs_days` (既定は `results_days` と同じ 14 日) より古いものは run の最後に消す
- syft のログ: `/var/lib/sbomops/logs/syft/<単位>.log` (スキャンごとに上書き)
- 実行履歴: `state.db` の `runs` テーブル (`sbomops status` で直近 5 回)

## 使い方

```sh
sbomops run [--only ID,...] [--force] [--no-scan] [--dry-run] [--no-notify] [--no-assess]
sbomops status                # 単位ごとの最終スキャン・所要時間・ピーク RSS・件数、直近の実行
sbomops targets [-v]          # 設定から展開した単位と、次回スキャンするか (-v は syft の引数も)
sbomops versions              # sbomops の版、syft / trivy の現行の版と最新の版、trivy の脆弱性 DB の版
sbomops findings [--all] [--unit 'proj:*'] [--json]
sbomops report [--all] [--unit 'proj:*'] [--no-packages] > report.md   # SBOM と検出の一覧を Markdown で出す
sbomops assess [--limit N]    # 通知対象を AI で評価して表示
sbomops test-notify [--dry-run]
```

`sbomops -v ...` で詳細ログ。設定ファイルは `-c`、`$SBOMOPS_CONFIG`、`/etc/sbomops/config.yaml` の順に探す。

`sbomops report` は、前回の `run` の結果から次の一覧を Markdown で標準出力に出す (スキャンや照合はしない)。

- 概要: 重大度ごとの未解消・修正版あり・KEV・通知対象の件数
- 脆弱性: 重大度ごとの表。同じ脆弱性・パッケージ・版は 1 行にまとめ、場所は 5 か所まで出す。
  既定は通知条件を満たすものだけで、`--all` ではノイズ・受容・通知条件外も分類付きで載せる
- SBOM: 対象ごとの作成日時・状態・件数と、パッケージの一覧 (折りたたみ)。`--no-packages` で一覧を省く

ホスト名・パス・未修正の脆弱性を含むので、置き場所と共有先に注意する。

時刻は内部 (状態 DB・ログ・ファイル名・コマンドの表示・受容リストの期限) ではすべて UTC で扱う。
Slack の通知だけ `2026-12-15 13:08 UTC (2026-12-15 22:08 JST)` のように日本時間を併記する。
`run` を動かす時刻は、systemd の timer (ホストのタイムゾーン) かコンテナの環境変数 `TZ` で決まる。

## 日次の流れ

1. 周期が来た単位だけ syft で SBOM (CycloneDX) を作り直す。期限切れの長いものから順に、`scan_budget` まで
   ハッシュで区別しても ID や保存名が重複すると該当単位を除外し、過去の検出を保持する。重複時はパス名や対象設定を見直す。
2. 脆弱性の情報を更新する: trivy の DB を更新し、KEV / EPSS を取り直す (毎回の実行 = 日次)。
   KEV / EPSS は検証後に保存し、更新失敗時は警告する。前回分の利用は取得から `enrich.refresh` + 24 時間未満に限り、それ以降は該当フィードなしで判定する。
   trivy DB の取得に失敗したら前回の分で照合し、通知に警告を載せる。trivy DB の作成日時が `trivy.db_max_age` (既定 1 日)
   より古いときも警告する
3. 全単位の最新 SBOM を `trivy sbom` で照合する
4. 状態 DB と突き合わせ、新規 / 継続 / 解消を決める。分類 (有効・ノイズ・受容) と通知条件を評価する
5. (任意) 通知対象を AI で評価する
6. Slack に 1 通にまとめて送る。送れたものだけ「通知済み」にする (失敗したら次回また送る)
   `max_items`、グループ内の ID 上限 (4 件)、ブロック上限で省略した検出は `repeat: once` でも次回の候補に残る。長い行は ID を優先して短縮する。
   失敗の警告には何が失敗したかだけを載せ、エラーの詳細は実行ログ (`<data_dir>/logs/`) にだけ残す。
   通知の末尾には、調査全体の開始・終了時刻と対象の数、失敗した対象 (5 件まで) の時刻 (`report_timings`) と、
   調査対象外にしたもの (無効・`skip` に一致・パスがない・時間切れ・SBOM なし など、`report_skipped`) を載せる。
   sbomops・syft・trivy の版と更新の有無、trivy の脆弱性 DB の版も載せる (`report_versions`)。
   コミットとビルド日時は分かるものだけ出す (sbomops はコンテナ版など埋め込んでビルドしたもの、syft はビルド日時。
   trivy は自身のビルド日時を出力しない)。
   対象ごとの所要時間は通知には並べず、次の場所で見る
   - syft: `sbomops status` の `sec` 列 (前回成功した分) と、実行ログの `scan <対象>` の次の行
   - trivy: 実行ログの `match <対象>` の行の末尾 (例: `match os: 12 件 (新規 0, 解消 0), trivy 3s`)。`sbomops status` には出ない

検出の同一性は「単位 + 脆弱性 ID + パッケージ名 + 場所」で判定する。パッケージを更新してもまだ脆弱な版なら
同じ検出のまま (版だけ更新)、脆弱でない版になれば解消になる。

## 分割の単位の調整

`targets` に並べた 1 項目が設定上の単位で、`path` を複数書くか `path_glob` を使うと 1 ディレクトリ = 1 単位に展開される。
単位名はパスから作る。日本語などを含むパスと、名前が重なるパスには、区別のためのハッシュが末尾に付く (例: `home:home_u-9d4ce547`)。
単位名が同じでも、対象種別・スキャン元・イメージ ID が変われば周期内でも SBOM を作り直す。
再作成できないときは生成元が異なる SBOM の照合を省略し、警告する。
旧版で別のパスの SBOM を照合した可能性がある場合は、更新後に一度 `sbomops run --force` で作り直す。

```yaml
targets:
  - {id: os, type: os-packages, every: 1d}
  - {id: projects, type: dir, path_glob: "/home/*/work/*", every: 7d, max_runtime: 30m, mem_max: 2G}
  - {id: containers, type: running-images, every: 7d}   # イメージ ID が変われば周期前でも作り直す
```

- 1 単位の syft が重い (時間切れ・メモリ超過) なら、`path_glob` で細かく分けるか `exclude` を足す (次の「調べないものの決まり方」)
- `sbomops status` の `sec` と `RSS` 列で単位ごとの負荷が分かる
- `scan_budget` を超えた単位は翌日に回る。毎日あふれるなら `every` を延ばす
- 単位を設定から外す (またはコンテナを止める) と、その単位の検出は解消扱いになる

## 調べないものの決まり方

外す場所は 5 段あり、上ほど早く (syft が読む前に) 外れる。下の 2 段は調べたうえで通知しないだけ。

| 段 | 書く場所 | 何を外すか | 通知の「調査対象外」 |
|---|---|---|---|
| 1. `skip` | `targets[].skip` (glob のリスト) | `path` / `path_glob` から展開したディレクトリを**単位ごと** | 出る (`skip に一致`) |
| 2. `exclude` | `targets[].exclude` と、全体の `exclude` | 単位の**中の**パス。syft に `--exclude` で渡す | 出ない |
| 3. 既定の除外 | コードに固定 (下の表)。全体の `exclude_tool_caches: false` でツールの置き場だけ外せる | 同上 | 出ない |
| 4. `noise` | `noise.paths` (glob) ほか | 見つかった検出をノイズに分類する (状態 DB には残る) | 出ない。`findings --all` で見える |
| 5. 受容リスト | `/etc/sbomops/accepted.tsv` | 脆弱性 ID・単位・パッケージを期限付きで受容 | 出ない。期限切れは警告 |

既定の除外 (3) は次のとおり。`dir` の単位すべてに付く。

- `./**/.git/**` と `data_dir` (sbomops 自身の SBOM ファイルを syft が読まないように)
- root が `/` の単位だけ: `/proc` `/sys` `/dev` `/run` `/tmp` `/var/tmp` `/var/cache` `/var/log` `/var/lib/docker` など
  (`sbomops/config.py` の `SYSTEM_EXCLUDES`)
- `exclude_tool_caches: true` (既定) のとき、ツールが取り直す置き場のうち実行されるコードを含まないもの
  (`TOOL_CACHE_EXCLUDES`、docs/adr/0024):
  - `**/.codex/.tmp/**`: Codex が起動時に同期する公式プラグイン一覧の複製。Codex が読み込むのは `~/.codex/plugins/cache/`
  - `**/.claude/plugins/marketplaces/**`: Claude Code のマーケットプレイスの複製。読み込むのは `~/.claude/plugins/cache/`
  - `**/.claude/plugins/.trash/**`: Claude Code が claude.ai との同期で外したプラグイン

`exclude` の書き方 (syft に渡す前に、単位の root からの相対に直す):

- `./` で始まる: root からの相対。`./sessions/**`
- `**/` で始まる: root の下のどこでも。`**/node_modules/.cache/**`。パターンの途中までが root に当たるときは、
  その続きも足す (`**/.codex/.tmp/**` は root が `~/.codex` の単位で `./.tmp/**` にもなる)。
  root の上の階層に当たるだけのもの (`**/vendor/**` を `/srv/vendor/pkg` の単位に) は足さない。単位ごと外すときは `skip` に書く
- `/` で始まる: ホスト上の絶対パス (glob 可)。`/home/*/.codex/.tmp` は root が `/home/alice/.codex` の単位で `./.tmp/**` になる。
  root の外を指すものは無視する。root そのものやその上を指すもの (`/home/*/.cache` を `/home/alice/.cache` の単位に) も無視するので、
  単位ごと外すときは `skip` に書く
- それ以外: root からの相対とみなし、`./` を付ける。`*.iso` は `./*.iso`、`**.bak/app/**` は `./**.bak/app/**` になる
- glob の文字 (`*` `?` `[`) を含まない結果には `/**` を付け、その下をまとめて外す

実際に syft に渡る除外は `sbomops targets -v` の `syft args` で確かめられる。除外を足しても、その単位の SBOM は
次の周期まで作り直されない。すぐに反映するなら `sbomops run --force --only <target id>`。

ディレクトリを丸ごと外すと、そこで実際に動いている依存も見なくなる。たとえば `~/.claude/plugins/cache/` や
`~/.codex/plugins/cache/` は、読み込まれるプラグインとその `node_modules` の置き場なので外さない。
プラグインの中のひな形 (新しいプロジェクト用の lockfile) だけを外すなら、その場所を狭く指定する。

## 通知ポリシーの例

緊急のものだけを、直るまで毎日:

```yaml
notify:
  policy:
    min_severity: CRITICAL
    only_fixable: true
    always_notify: {kev: true, epss_gte: 0.3}
    repeat: until_fixed
    remind_every: 1d
```

新規の HIGH 以上を 1 回だけ、未対応の催促は週 1:

```yaml
notify:
  policy: {min_severity: HIGH, repeat: until_fixed, remind_every: 7d}
```

受容リスト (`/etc/sbomops/accepted.tsv`) の書式は `vuln_id unit package 期限 理由` (空白区切り、glob 可)。
期限 (UTC の日付) を過ぎると通常の通知対象に戻り、警告にも出る。

## AI による評価

```yaml
assess:
  enabled: true
  engine: claude        # claude | codex | command
  run_as: alice         # root の systemd から呼ぶとき、CLI にログイン済みのユーザー
  max_per_run: 20
  cache: 30d
```

- claude は `claude -p --output-format json --tools ""` (ツールなし)、codex は `codex exec --sandbox read-only` で呼ぶ
- 権限移譲には `/usr/sbin/runuser` と `/usr/bin/env` が必要。評価結果の `out.txt` は実行ユーザー所有の通常ファイル (リンク不可、最大 1 MiB) にする。Python 版は `PYTHONPATH` とユーザーサイトを使わない。
- `enabled` は引用符なしの `true` / `false` で書く。`"false"` のような文字列や数は設定エラーになる (`notify.slack`・`notify.heartbeat` の `enabled` も同じ)
- 評価は検出ごとにキャッシュし、`cache` の期間は再評価しない
- 外部の API に送られるのは CVE ID、パッケージ名・版・修正版、重大度、KEV/EPSS、場所と単位名
  (`redact` でホスト名と `/home/<user>` を伏せる)。送りたくない環境では無効のままにする
- `engine: command` なら、stdin でプロンプトを受け JSON 配列を stdout に返す任意のコマンドを使える

## 開発

```sh
scripts/install-tools.sh .tools            # 開発用に syft / trivy をリポジトリ内へ
python3 -m unittest discover -s tests -t .  # 偽の syft / trivy で日次の流れも試験する
bin/sbomops -c config/local-dev.yaml run --dry-run   # data_dir を書き換えた設定で一般ユーザーでも動く
```

通知先を足すときは `sbomops/notify/base.py` の `Notifier` を継承して `render` / `send` を実装し、
`sbomops/notify/__init__.py` の `REGISTRY` に登録する (設定は `notify.<名前>.enabled`)。

振る舞いを変えるときは Python 版・Go 版・`spec/` を一緒に直す (手順は [spec/README.md](spec/README.md))。

```sh
python3 spec/gen.py                        # Python 版から spec の期待値を作り直す
(cd go && go test ./...)                   # Go 版が spec を満たすか
```
