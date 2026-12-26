# Linux セットアップ（ソースビルド・直接インストール）

`.deb` パッケージを使わず、ソースからビルドしたバイナリを `/usr/local/bin`・`/etc/systemd/system`・`/etc/udev/rules.d` へ直接配置する手順です。Arch Linux / Fedora / Alpine 以外の一般的な systemd ベース Linux や開発検証環境向けです。

---

## 1. ビルド

### 通常ビルド（ホスト / クライアント / GUI）

```bash
# ワークスペース全体をリリースビルド
cargo build --release

# 個別ビルド例
cargo build --release -p netkvm-hostd -p netkvm-gui
cargo build --profile release-pi -p netkvm-clientd
```

生成バイナリ:
- `target/release/netkvm-hostd`
- `target/release/netkvm-gui`
- `target/release-pi/netkvm-clientd`（または `target/release/netkvm-clientd`）

### Raspberry Pi（512MB RAM / ARM64・ARMv7）向けクロスビルド

`netkvm-clientd` はシングルスレッド Tokio ランタイムと `release-pi` プロファイル（`opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`）により省メモリ・小バイナリで動作し、GUI 依存（`iced`, `ksni`）は一切含まれません。

```bash
./packaging/scripts/build-rpi.sh
```

`cargo-zigbuild`（推奨）または `cross` を使用して以下の静的 musl バイナリを `dist/rpi/` に出力します:
- `dist/rpi/netkvm-clientd-aarch64-unknown-linux-musl`
- `dist/rpi/netkvm-clientd-armv7-unknown-linux-musleabihf`

---

## 2. 専用ユーザー・udev ルール・`uinput` の準備（ホスト・クライアント共通）

```bash
# 専用サービスグループ・ユーザー作成（ホスト側で input デバイスを読むため input グループ所属）
sudo groupadd --system netkvm || true
sudo useradd --system --gid netkvm --no-create-home --shell /usr/sbin/nologin --groups input netkvm || true

# 起動時に uinput カーネルモジュールを自動ロード
echo "uinput" | sudo tee /etc/modules-load.d/netkvm-uinput.conf >/dev/null
sudo modprobe uinput || true

# udev ルールを配置して /dev/uinput および /dev/input/event* へのアクセスを許可
sudo install -m 0644 packaging/linux/99-netkvm-uinput.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger --action=change --subsystem-match=misc --sysname-match=uinput
sudo udevadm trigger --subsystem-match=input

# 設定・証明書ディレクトリ作成
sudo install -d -o netkvm -g netkvm -m 0750 /etc/netkvm
```

---

## 3. ホスト PC（`netkvm-hostd` + `netkvm-gui`）

```bash
sudo install -m 0755 target/release/netkvm-hostd /usr/local/bin/
sudo install -m 0755 target/release/netkvm-gui /usr/local/bin/
sudo install -m 0644 packaging/linux/netkvm-hostd.service /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now netkvm-hostd.service
```

GUI を起動するユーザーは `netkvm-hostd` の IPC ソケット（`/run/netkvm/hostd.sock`, グループ `netkvm` / モード `0660`）へアクセスできるよう `netkvm` グループに追加し、再ログインしてください:

```bash
sudo usermod -aG netkvm "$USER"
```

GUI の起動オプション:

```bash
# 通常起動
netkvm-gui

# トレイ常駐のみで起動（初期ウィンドウ非表示）
netkvm-gui --start-minimized

# ソケットパスを指定（環境変数 NETKVM_HOSTD_SOCKET でも可）
netkvm-gui --socket /run/netkvm/hostd.sock
```

---

## 4. Linux クライアント（`netkvm-clientd`）

```bash
sudo install -m 0755 target/release-pi/netkvm-clientd /usr/local/bin/
sudo install -m 0644 packaging/linux/netkvm-clientd.service /etc/systemd/system/

# 初回ペアリング（表示された IP:24801 と 6 桁 PIN をホスト GUI に入力）
sudo -u netkvm netkvm-clientd pair --config-dir /etc/netkvm

sudo systemctl daemon-reload
sudo systemctl enable --now netkvm-clientd.service
```

ファイアウォールを使用している場合は、mTLS 入力用 `TCP 24800` とペアリング用 `TCP 24801` を LAN 内で許可してください。

ペアリング手順やショートカット切替については [README.md](../README.md) を参照してください。
