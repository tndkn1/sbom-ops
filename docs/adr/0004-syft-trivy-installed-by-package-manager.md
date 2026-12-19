# 0004. syft / trivy は事前に apt / dnf で入れ、install.sh では入れない

- 状態: 採用
- 日付: 2026-12-12 (遡って記録)

## 背景

以前の install.sh は syft / trivy を取得して `/opt/sbomops/bin` に置いていた。
この置き方は apt / dnf の管理外なので `apt upgrade` / `dnf upgrade` では更新されず、入れ直しが必要だった (6f8a788)。

## 決定

- syft / trivy は事前にパッケージとして入れる。trivy は公式の apt / yum リポジトリ、
  syft は公式リポジトリがないため GitHub Releases の .deb / .rpm をパッケージとして入れる。社内ミラーや構成管理でもよい
- install.sh は syft / trivy を取得せず、`PATH` になければ止まる (`--no-tools` は廃止)
- 以前の install.sh が `/opt/sbomops/bin` に置いた syft / trivy は削除する (残っているとパッケージ版より優先して使われるため)
- `scripts/install-tools.sh` は開発・CI・コンテナイメージ用として残す

## 検討した他の案

- install.sh で取得し続ける: OS の更新の仕組みで syft / trivy が更新されず、古いまま残る

## 結果

- trivy は OS の更新と一緒に更新される。syft は .deb / .rpm を入れ直す必要がある
- 古いままにならないよう、run の開始時と `sbomops versions` で現行と最新の版を表示する (cccdfe5)
- コンテナ版はイメージの更新で syft / trivy を更新する
