#!/usr/bin/env bash
# CI の image ジョブ用に、既知の脆弱性がある古い版のパッケージ情報だけを置いた小さなディレクトリを作る。
# パッケージの本体は入れない (syft が読むメタデータだけ)。
# DEST の直下は 1 ディレクトリ = 1 単位になるように分ける (path_glob の展開を確かめるため)。
#   usage: scripts/smoke-fixture.sh DEST
set -euo pipefail

DEST="${1:?usage: $0 DEST}"

py="$DEST/py/lib/python3/site-packages/requests-2.19.0.dist-info"
js="$DEST/js"
mkdir -p "$py" "$js"
printf 'Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n' > "$py/METADATA"
cat > "$js/package-lock.json" <<'EOF'
{
  "name": "smoke", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "smoke", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
    "node_modules/lodash": {"version": "4.17.4"}
  }
}
EOF
