# 0024. ツールが取り直す置き場を既定で外し、除外の書き方を揃える

- 状態: 提案
- 日付: 2027-01-02

## 背景

ホームの隠しディレクトリを `path_glob` で単位にすると、`~/.codex/.tmp/plugins/` (Codex が起動時に同期する公式プラグイン一覧の
git の複製) や `~/.claude/plugins/marketplaces/` (Claude Code のマーケットプレイスの複製) の中にある、プラグインやひな形の
lockfile (`package-lock.json`・`pnpm-lock.yaml`・`bun.lock`) から検出が出る。どちらも一覧を見るための複製で、
読み込まれるのは `plugins/cache/` に写したものだけ。消しても次の起動で取り直されるので、消して片付けることもできない。

除外の決まり方もわかりにくかった。

- 除外を書けるのは target ごとの `exclude` だけで、ホスト全体で外したいものを target ごとに繰り返す必要があった
- `/home/*/.codex/.tmp` のような絶対パスの glob は、単位の root (`/home/alice/.codex`) と文字列の先頭が一致しないため、
  警告もなく捨てられていた
- `**/` で始まるものは syft が単位の root の下に付けて比べるため、`**/.codex/.tmp/**` は root が `~/.codex` の単位に効かなかった

## 決定

- 全体の `exclude` (既定は空) を足す。`dir` の単位すべてで、各 target の `exclude` に足して使う
- `TOOL_CACHE_EXCLUDES` (`spec/defaults.json` の `tool_cache_excludes`) を既定で外す。`exclude_tool_caches: false` で止められる。
  載せるのは、ツールが取り直し、かつ実行されるコードを含まない置き場だけ:
  `**/.codex/.tmp/**`・`**/.claude/plugins/marketplaces/**`・`**/.claude/plugins/.trash/**`
- 読み込まれるプラグインの置き場 (`~/.codex/plugins/cache/`・`~/.claude/plugins/cache/`) は外さない
- `exclude` の書き方を次のとおりにする (両実装)
  - 絶対パスの glob は要素ごとに単位の root と突き合わせ、root より下の部分を相対にする
  - `**/` で始まるものは、パターンの途中までが root に当たるとき、その続きも相対にして足す
  - `**` が複数あるときも、root への当て方をすべて調べる。ただし、2 つ目以降の `**` で単位全体が外れるだけのもの
    (root が `/srv/vendor/pkg` のときの `**/vendor/**`) は足さない。何も調べないまま通知にも出ないのを避けるため。
    単位ごと外すのは `skip` に任せる
- `exclude` は文字列のリストだけを受け付ける (全体・target とも)
- 外す段 (skip・exclude・既定の除外・noise・受容リスト) を README の「調べないものの決まり方」にまとめる

## 検討した他の案

- `~/.codex`・`~/.claude` を丸ごと `skip`: 実際に動くプラグインとその `node_modules` も見なくなる
- 各ホストの設定に `exclude` を書くだけ (コードを変えない): ホストごとに書き忘れうるうえ、絶対パスの glob が捨てられる問題が残る
- `noise.paths` で通知だけ止める: 調べる時間とメモリは変わらず、置き場が大きいほど無駄になる
- 既定の除外を `skip` のように通知の「調査対象外」に出す: 単位の中の除外は数が多く、毎日同じ行が並ぶ

## 結果

- 互換性: 更新すると、既定の除外に当たる場所の検出は、その単位を次に作り直したときに解消になる。
  すぐに反映するなら `sbomops run --force --only <target id>`。これまでどおり調べたいホストは `exclude_tool_caches: false`
- これまで捨てられていた絶対パスの glob の `exclude` が効くようになる。意図せず書いていたものがあれば、その場所は調べなくなる
- ツールの置き場が変わったら `TOOL_CACHE_EXCLUDES` を直す。足すのは「取り直される」「実行されない」の両方を満たすものだけ
- 試験: `spec/cases/util.json` の `excludes`・`spec/cases/config.json`・`spec/defaults.json` (両実装)、
  `tests/test_units.py` と `go/internal/sbomops/excludes_test.go` (除外の順)
