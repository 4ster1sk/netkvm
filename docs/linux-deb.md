# Linux セットアップ（Debian / Ubuntu `.deb` パッケージ経由）

Debian 12 (Bookworm) 以降（Debian 13 Trixie / Raspberry Pi OS Bookworm 以降 / Ubuntu 24.04 以降など glibc 2.36 以降互換環境）向けに、独立インストール可能な 3 種類の `.deb` パッケージを提供しています。

3 パッケージすべてを同一マシンへ同時インストールしてもファイル衝突は発生しません。

---

## パッケージ一覧

| パッケージ | 対応アーキテクチャ | 主な同梱ファイル |
|---|---|---|
| `netkvm-clientd_<ver>_<arch>.deb` | `amd64`, `arm64`, `armhf` | `/usr/bin/netkvm-clientd`, `/usr/lib/systemd/system/netkvm-clientd.service`, `/usr/lib/udev/rules.d/99-netkvm-clientd-uinput.rules`, `/usr/lib/modules-load.d/netkvm-clientd-uinput.conf` |
| `netkvm-hostd_<ver>_<arch>.deb` | `amd64`, `arm64` | `/usr/bin/netkvm-hostd`, `/usr/lib/systemd/system/netkvm-hostd.service`, `/usr/lib/udev/rules.d/99-netkvm-hostd-uinput.rules`, `/usr/lib/modules-load.d/netkvm-hostd-uinput.conf` |
| `netkvm-gui_<ver>_<arch>.deb` | `amd64`, `arm64` | `/usr/bin/netkvm-gui`, `/usr/share/applications/netkvm-gui.desktop` |

`netkvm-hostd` / `netkvm-clientd` のインストール時には、`netkvm` システムユーザー・グループ、`/etc/netkvm`（`0750 netkvm:netkvm`）、udev ルール、`uinput` モジュール自動ロード設定が自動でセットアップされます。

---

## インストール手順

GitHub Releases または GitHub Actions Artifact から対象アーキテクチャの `.deb` ファイルを取得してください。

### 1. ホスト PC（物理キーボード・マウスが接続されている Linux）

```bash
# ホストデーモンと GUI をインストール
sudo apt install ./netkvm-hostd_*_amd64.deb ./netkvm-gui_*_amd64.deb

# GUI から /run/netkvm/hostd.sock へ接続できるようログインユーザーを netkvm グループに追加
sudo usermod -aG netkvm "$USER"

# デーモンを有効化・起動
sudo systemctl enable --now netkvm-hostd.service
```

> グループ追加を反映するため、一度デスクトップセッションを再ログインしてから `netkvm-gui` を起動してください。

GUI の起動オプション:

```bash
# 通常起動（アプリケーションメニューの「netkvm」からも起動可能）
netkvm-gui

# トレイ常駐のみで起動（初期ウィンドウ非表示）
netkvm-gui --start-minimized

# ソケットパスを指定（環境変数 NETKVM_HOSTD_SOCKET でも可）
netkvm-gui --socket /run/netkvm/hostd.sock
```

### 2. クライアント PC / Raspberry Pi（操作先 Linux / CLI 環境）

Raspberry Pi OS (64bit) は `arm64`、32bit OS は `armhf`、x86_64 Linux は `amd64` を選択します。

```bash
# 例: ARM64（Raspberry Pi 3/4/5 / Zero 2 W 64bit OS）
sudo apt install ./netkvm-clientd_*_arm64.deb

# ペアリング待機を実行し、表示された IP:24801 と 6 桁 PIN をホスト GUI に入力
sudo -u netkvm netkvm-clientd pair --config-dir /etc/netkvm

# デーモンを有効化・起動（CLI / TTY ログイン画面でも動作）
sudo systemctl enable --now netkvm-clientd.service
```

ファイアウォール（`ufw` / `nftables` 等）を使用している場合は、LAN 内で以下を許可してください:
- `TCP 24800`: mTLS 1.3 入力転送（常時）
- `TCP 24801`: SPAKE2 ペアリング（ペアリング時のみ一時待機）

---

## アンインストール

```bash
# 通常の削除（/etc/netkvm の設定・証明書は保持）
sudo apt remove netkvm-hostd netkvm-gui netkvm-clientd

# 完全削除（両デーモン削除後に /etc/netkvm が空であればディレクトリも削除）
sudo apt purge netkvm-hostd netkvm-clientd
```

---

## `.deb` パッケージのローカルビルド

`packaging/debian/build-deb.sh` を使用して、ビルド済みバイナリから再現性高く `.deb` を生成できます（出力先デフォルト: `dist/`）。

```bash
# バイナリをビルド
cargo build --profile release-pi -p netkvm-clientd
cargo build --release -p netkvm-hostd -p netkvm-gui

# 個別パッケージの生成
./packaging/debian/build-deb.sh netkvm-clientd \
  --arch amd64 \
  --binary target/release-pi/netkvm-clientd
./packaging/debian/build-deb.sh netkvm-hostd \
  --arch amd64 \
  --binary target/release/netkvm-hostd
./packaging/debian/build-deb.sh netkvm-gui \
  --arch amd64 \
  --binary target/release/netkvm-gui

# 現在のアーキテクチャ向けに一括生成
./packaging/debian/build-deb.sh all --arch amd64

# Debian 12 (glibc 2.36) 互換性チェック
./packaging/debian/check-glibc.sh --max-glibc 2.36 \
  target/release-pi/netkvm-clientd \
  target/release/netkvm-hostd \
  target/release/netkvm-gui
```

ペアリング手順やショートカット切替については [README.md](../README.md) を参照してください。
