#!/bin/bash
# コンテナの自動更新を、このユーザーの systemd に入れる (何度実行してもよい)。
#   container/updater/install.sh              入れて有効にする
#   container/updater/install.sh --uninstall  外す (コンテナと設定はそのまま)
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
LIB=$HOME/.local/lib/sbomops
UNITS=$HOME/.config/systemd/user
ARGS=${SBOMOPS_UPDATE_CONF:-$HOME/.config/sbomops}/docker-args

if [ "${1:-}" = --uninstall ]; then
  systemctl --user disable --now sbomops-update.timer 2>/dev/null || true
  rm -f "$LIB/update.sh" "$UNITS/sbomops-update.service" "$UNITS/sbomops-update.timer"
  systemctl --user daemon-reload
  echo "外しました"
  exit 0
fi
[ $# -eq 0 ] || { echo "使い方: $0 [--uninstall]" >&2; exit 2; }
[ -r "$ARGS" ] || { echo "先に $ARGS を作ってください (container/README.md)" >&2; exit 1; }
install -d -m 0755 "$LIB" "$UNITS"
install -m 0755 "$SRC/update.sh" "$LIB/update.sh"
"$LIB/update.sh" --check
install -m 0644 "$SRC/sbomops-update.service" "$SRC/sbomops-update.timer" "$UNITS/"
systemctl --user daemon-reload
systemctl --user enable --now sbomops-update.timer
[ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" = yes ] \
  || echo "注意: ログインしていない間と起動時にも動かすには、sudo loginctl enable-linger $(id -un) が必要です"
systemctl --user list-timers sbomops-update.timer --no-pager
