#!/bin/bash
# sbomops のコンテナを、GitHub の最新のリリースに更新する (ホストで動かす。ADR 0019)。
#   update.sh           新しいリリースがあれば作り直す。起動に失敗したら元のコンテナに戻す
#   update.sh --check   確かめるだけで、何も変えない
#   update.sh --retry   前に失敗した版も、もう一度試す
# docker run の引数は $CONF/docker-args に 1 行 1 引数で書く (container/README.md)。
set -uo pipefail

REPO=tndkn1/sbom-ops
IMAGE=ghcr.io/$REPO
NAME=sbomops
ROLLBACK=sbomops-rollback
VOLUME=${SBOMOPS_DATA_VOLUME:-sbomops-data}
CONF=${SBOMOPS_UPDATE_CONF:-$HOME/.config/sbomops}
STATE=${SBOMOPS_UPDATE_STATE:-$HOME/.local/state/sbomops-update}
WAIT=${SBOMOPS_UPDATE_WAIT:-5}      # 起動の確認の間隔 (秒)

say() { echo "$*"; }
die() { echo "中止: $* (コンテナは変えていない)" >&2; exit 1; }

check= retry=
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  --retry) retry=1 ;;
  *) echo "使い方: $0 [--check | --retry]" >&2; exit 2 ;;
esac

for c in docker curl flock timeout; do
  command -v "$c" >/dev/null || die "$c がない"
done
mkdir -p "$STATE" || die "$STATE を作れない"
exec 9>"$STATE/lock" || die "$STATE/lock を開けない"
flock -n 9 || die "ほかの更新が動いている"

exists() { timeout 60 docker container inspect "$1" >/dev/null 2>&1; }
running() { [ "$(timeout 60 docker container inspect -f '{{.State.Running}} {{.RestartCount}}' "$NAME" 2>/dev/null)" = "true 0" ]; }
label() { timeout 60 docker image inspect -f "{{index .Config.Labels \"org.opencontainers.image.$2\"}}" "$1" 2>/dev/null; }

timeout 60 docker version >/dev/null 2>&1 || die "docker に接続できない"

# 前回の入れ替えが途中で切れていたら、元のコンテナに戻す
if ! exists "$NAME"; then
  exists "$ROLLBACK" || die "コンテナ $NAME がない"
  say "入れ替えが途中で切れている。$ROLLBACK に戻す必要がある"
  [ -z "$check" ] || exit 0
  timeout 60 docker rename "$ROLLBACK" "$NAME" && timeout 60 docker start "$NAME" >/dev/null || die "元のコンテナに戻せない"
fi
[ "$(timeout 60 docker container inspect -f '{{.State.Running}}' "$NAME")" = true ] \
  || { say "コンテナ $NAME は止めてあるので、更新しない"; exit 0; }

# ---- 引数 (シェルでは解釈しない)
args=()
[ -r "$CONF/docker-args" ] || die "$CONF/docker-args がない"
while IFS= read -r l || [ -n "$l" ]; do
  case "$l" in
    ""|"#"*) ;;
    *:/var/lib/sbomops|*:/var/lib/sbomops:*|*=/var/lib/sbomops*) die "docker-args に /var/lib/sbomops のマウントは書かない (ボリューム $VOLUME を付ける)" ;;
    *) args+=("$l") ;;
  esac
done < "$CONF/docker-args"
[ "${#args[@]}" -gt 0 ] || die "$CONF/docker-args が空"

# ---- 版を比べる
url=$(curl -sS --max-time 30 --proto '=https' -o /dev/null -w '%{redirect_url}' "https://github.com/$REPO/releases/latest") \
  || die "最新のリリースを調べられない"
[[ $url =~ ^https://github\.com/$REPO/releases/tag/v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || die "リリースの版を読めない"
new=${BASH_REMATCH[1]}
cur=$(timeout 180 docker exec "$NAME" sbomops versions 2>/dev/null | sed -n 's/^sbomops: \([0-9][0-9.]*\) .*/\1/p' | head -n 1)
[[ $cur =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "動いているコンテナの版を読めない"
if [ "$cur" = "$new" ] || [ "$(printf '%s\n' "$cur" "$new" | sort -V | tail -n 1)" = "$cur" ]; then
  say "更新なし: 現行 $cur / 最新のリリース $new"
  exit 0
fi
say "更新あり: 現行 $cur / 最新のリリース $new"
if [ -z "$retry" ] && [ "$(cat "$STATE/failed-version" 2>/dev/null)" = "$new" ]; then
  say "$new は前に起動に失敗したので、見送る (もう一度試すには --retry)"
  exit 0
fi
[ -z "$check" ] || exit 0

# ---- 入れ替える前に確かめる
img=$IMAGE:$new
timeout 900 docker pull -q "$img" >/dev/null || die "$img を取得できない"
commit=$(curl -fsS --max-time 30 --proto '=https' -H 'Accept: application/vnd.github.sha' \
  "https://api.github.com/repos/$REPO/commits/v$new") || die "リリースのコミットを調べられない"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "リリースのコミットを読めない"
[ "$(label "$img" revision)" = "$commit" ] || die "イメージがリリースのコミットから作られていない"
timeout 300 docker run --rm --pull never "${args[@]}" --tmpfs /var/lib/sbomops "$img" targets >/dev/null \
  || die "新しい版で設定を読めない"
top=$(timeout 60 docker top "$NAME") || die "実行中の処理を調べられない"
if grep -qE 'sbomops run|syft|trivy' <<<"$top"; then
  say "日次の処理が動いているので、次の機会に更新する"
  exit 0
fi

# ---- 入れ替える
rollback() {
  trap '' INT TERM HUP
  echo "失敗: $1。元のコンテナに戻す" >&2
  [ "$1" = 中断された ] || echo "$new" > "$STATE/failed-version"
  if exists "$ROLLBACK"; then
    timeout 60 docker logs --tail 30 "$NAME" 2>&1 | sed -E 's#://[^ ]+#://***#g' >&2
    timeout 120 docker rm -f "$NAME" >/dev/null 2>&1
    timeout 60 docker rename "$ROLLBACK" "$NAME"
  fi
  if timeout 60 docker start "$NAME" >/dev/null; then echo "元のコンテナ ($cur) で動いている" >&2
  else echo "元のコンテナも起動できない。手で直す必要がある" >&2; fi
  exit 1
}
old_image=
if exists "$ROLLBACK"; then
  old_image=$(timeout 60 docker container inspect -f '{{.Image}}' "$ROLLBACK")
  timeout 60 docker rm "$ROLLBACK" >/dev/null || die "前の $ROLLBACK を消せない"
fi
trap 'rollback "中断された"' INT TERM HUP
timeout 120 docker stop -t 30 "$NAME" >/dev/null || rollback "停止できない"
timeout 60 docker rename "$NAME" "$ROLLBACK" || rollback "名前を変えられない"
timeout 120 docker run -d --pull never --name "$NAME" --restart unless-stopped "${args[@]}" \
  -v "$VOLUME:/var/lib/sbomops" "$img" >/dev/null || rollback "起動できない"
# 入口のスクリプトは、設定を読めたあとに自分の版を出す
ok=
for _ in $(seq 36); do
  sleep "$WAIT"
  running || break
  if timeout 60 docker logs "$NAME" 2>&1 | grep -F "sbomops: $new " >/dev/null; then ok=1; break; fi
done
[ -n "$ok" ] || rollback "起動を確かめられない"
sleep "$WAIT"
running || rollback "起動したあとに落ちた"
trap - INT TERM HUP
rm -f "$STATE/failed-version"
[ -z "$old_image" ] || timeout 120 docker image rm "$old_image" >/dev/null 2>&1   # ほかで使っていれば消えずに残る
say "更新した: $cur → $new (元のコンテナは $ROLLBACK として止めてある)"
