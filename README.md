# netkvm

**netkvm** は、1 台の Linux ホストに接続された物理キーボード・マウスを、LAN 上の複数マシン（Linux / Raspberry Pi / Windows / macOS）へ低遅延・暗号化（mTLS 1.3）で切り替えて操作できるソフトウェア KVM スイッチです。

## アーキテクチャ

```text
[物理キーボード / マウス]
         │ (Linux evdev / uinput)
         ▼
  ┌──────────────┐   Unix Domain Socket    ┌──────────────┐
  │ netkvm-hostd │ ◄─────────────────────► │  netkvm-gui  │
  │ (Linux Host) │   (/run/netkvm/hostd.sock)│ (iced + ksni)│
  └──────┬───────┘                         └──────────────┘
         │  mTLS 1.3 (TCP 24800) / SPAKE2 Pairing (TCP 24801)
         ▼
  ┌──────────────────────────┐
  │      netkvm-clientd      │
  ├──────────────────────────┤
  │ Linux   : /dev/uinput    │
  │ Windows : Service +      │
  │           Session Helper │
  │ macOS   : Karabiner      │
  │           VirtualHID /   │
  │           CGEvent Agent  │
  └──────────────────────────┘
```

### ワークスペース構成

| クレート | 役割 |
|---|---|
| `crates/netkvm-proto` | バイナリイベントプロトコル、USB HID キーマップ（JIS 対応）、修飾キーリマップ |
| `crates/netkvm-crypto` | 自己署名証明書生成、mTLS 1.3 設定、SPAKE2（6 桁 PIN）ペアリング、トラストストア |
| `crates/netkvm-ipc` | `netkvm-hostd` ⇔ `netkvm-gui` 間の改行区切り JSON IPC プロトコル |
| `crates/netkvm-hostd` | Linux ホスト常駐デーモン（evdev 捕捉、ホットキー判定、マウス結合、mTLS クライアント接続） |
| `crates/netkvm-gui` | Linux ホスト用デスクトップ GUI & システムトレイ（`iced` + `ksni`） |
| `crates/netkvm-clientd` | クロスプラットフォームクライアントデーモン（GUI 依存なし・省メモリ設計） |

---

## ビルド方法

### 通常ビルド（ホスト / クライアント / GUI）

```bash
# ワークスペース全体をリリースビルド
cargo build --release

# 個別ビルド例
cargo build --release -p netkvm-hostd -p netkvm-gui
cargo build --release -p netkvm-clientd
```

生成バイナリ:
- `target/release/netkvm-hostd`
- `target/release/netkvm-gui`
- `target/release/netkvm-clientd`

### Raspberry Pi（512MB RAM / ARM64・ARMv7）向けクロスビルド

`netkvm-clientd` はシングルスレッド Tokio ランタイムと `release-pi` プロファイル（`opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`）により省メモリ・小バイナリで動作します。GUI 依存（`iced`, `ksni`）は一切含まれません。

```bash
./packaging/scripts/build-rpi.sh
```

`cargo-zigbuild`（推奨）または `cross` を使用して以下の静的 musl バイナリを `dist/rpi/` に出力します:
- `dist/rpi/netkvm-clientd-aarch64-unknown-linux-musl`
- `dist/rpi/netkvm-clientd-armv7-unknown-linux-musleabihf`

---

## Linux セットアップ（Debian / Ubuntu `.deb` パッケージ）

Debian 12 (Bookworm) 以降（および Ubuntu 24.04 以降など glibc 2.36 以降の互換環境）向けに、独立インストール可能な 3 種類の `.deb` パッケージを提供しています。3 パッケージすべてを同一マシンへ同時インストールしてもファイル衝突は発生しません。

| パッケージ | 対応アーキテクチャ | 内容 |
|---|---|---|
| `netkvm-clientd_<ver>_<arch>.deb` | `amd64`, `arm64`, `armhf` | クライアントデーモン（`/usr/bin/netkvm-clientd`, `/usr/lib/systemd/system/`, udev ルール, `modules-load.d`） |
| `netkvm-hostd_<ver>_<arch>.deb` | `amd64`, `arm64` | ホストデーモン（`/usr/bin/netkvm-hostd`, `/usr/lib/systemd/system/`, udev ルール, `modules-load.d`） |
| `netkvm-gui_<ver>_<arch>.deb` | `amd64`, `arm64` | デスクトップ GUI & トレイ（`/usr/bin/netkvm-gui`, `.desktop` エントリ） |

### `.deb` パッケージのインストール

GitHub Releases から対象の `.deb` を取得し、`apt` でインストールします（`netkvm` システムユーザー・グループ、`/etc/netkvm`、udev ルール、systemd ユニットが自動設定されます）:

```bash
# ホスト（netkvm-hostd + netkvm-gui）
sudo apt install ./netkvm-hostd_*_amd64.deb ./netkvm-gui_*_amd64.deb
sudo usermod -aG netkvm "$USER"
sudo systemctl enable --now netkvm-hostd.service

# クライアント（Linux PC / Raspberry Pi）
sudo apt install ./netkvm-clientd_*_arm64.deb
sudo -u netkvm netkvm-clientd pair --config-dir /etc/netkvm
sudo systemctl enable --now netkvm-clientd.service
```

### `.deb` パッケージのローカルビルド

`packaging/debian/build-deb.sh` を使用して、ビルド済みバイナリから再現性高く `.deb` を生成できます（出力先デフォルト: `dist/`）:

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

---

## Linux セットアップ（手動配置: systemd / udev）

### 1. 専用ユーザーと udev ルールの配置（ホスト・クライアント共通）

```bash
# 専用サービスユーザー作成（input グループ所属）
sudo useradd --system --no-create-home --groups input netkvm || true

# udev ルールを配置して /dev/uinput および /dev/input/event* へのアクセスを許可
sudo install -m 0644 packaging/linux/99-netkvm-uinput.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger

# 設定ディレクトリ作成
sudo install -d -o netkvm -g input -m 0750 /etc/netkvm
```

### 2. ホスト（`netkvm-hostd` + `netkvm-gui`）

```bash
sudo install -m 0755 target/release/netkvm-hostd /usr/local/bin/
sudo install -m 0755 target/release/netkvm-gui /usr/local/bin/
sudo install -m 0644 packaging/linux/netkvm-hostd.service /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now netkvm-hostd
```

GUI を起動するユーザーは `netkvm-hostd` の IPC ソケット（`/run/netkvm/hostd.sock`, グループ `netkvm` / モード `0660`）へアクセスできるよう `netkvm` グループに追加してください:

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

### 3. Linux クライアント（`netkvm-clientd`）

```bash
sudo install -m 0755 target/release/netkvm-clientd /usr/local/bin/
sudo install -m 0644 packaging/linux/netkvm-clientd.service /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now netkvm-clientd
```

ファイアウォールを使用している場合は、mTLS 入力用 `TCP 24800` とペアリング用 `TCP 24801` を LAN 内で許可してください。

---

## ペアリング手順

1. **クライアント側** でワンショットの SPAKE2 ペアリング待機を開始します:

   ```bash
   netkvm-clientd pair --config-dir /etc/netkvm
   ```

   ローカル IP アドレス（デフォルトポート `24801`）と **6 桁 PIN** が表示されます。

2. **ホスト側 GUI (`netkvm-gui`)** の **「ペアリング」タブ** を開き、以下を入力して **「ペアリング開始」** をクリックします:
   - クライアントアドレス（例: `192.168.1.20:24801`）
   - 6 桁 PIN
   - 表示名（例: `MacBook Pro`, `Windows PC`, `Raspberry Pi`）
   - 初期ショートカット（任意）

3. SPAKE2 による鍵交換と証明書フィンガープリントの相互登録が完了すると、クライアント側の `netkvm-clientd run` へホストが自動的に mTLS 1.3 接続します。

クライアント側の信頼済みホスト管理コマンド:

```bash
netkvm-clientd list-hosts --config-dir /etc/netkvm
netkvm-clientd revoke <ホスト名またはフィンガープリント> --config-dir /etc/netkvm
```

---

## ショートカット切替と緊急脱出キー

| 操作 | デフォルトショートカット | 説明 |
|---|---|---|
| ローカル PC へ復帰 | `RightCtrl + F1` | GUI のローカル PC カードから変更可能 |
| 各クライアントへ切替 | クライアントごとに設定 | `RightCtrl + F2` など、GUI の詳細設定またはペアリング時に割り当て |
| **緊急脱出キー** | **`LeftCtrl + RightCtrl + Esc`** | **ハードコード固定**。どのような状態でも即座に全キー解放（`ReleaseAll`）しローカル PC へ強制復帰 |

ネットワーク切断やクライアント無応答時も、クライアント側の Dead-Man's Switch（ハートビートタイムアウト、デフォルト 3000 ms）により押しっぱなしキーが自動解放され、ホスト側も自動的にローカル PC へ復帰します。

---

## Windows クライアントのセットアップ概要

Windows では **Windows Service**（セッション 0 でネットワーク受信・`SendSAS` による Ctrl+Alt+Del 対応）と **Session Helper**（アクティブなデスクトップセッションでの入力注入）構成で動作します。

1. `netkvm-clientd.exe` を `C:\Program Files\netkvm\netkvm-clientd.exe` に配置します。
2. 管理者 PowerShell でペアリングを実施します:

   ```powershell
   & "C:\Program Files\netkvm\netkvm-clientd.exe" pair --config-dir "$env:ProgramData\netkvm"
   ```

3. 付属スクリプトでサービス登録・`SoftwareSASGeneration` 有効化・ファイアウォール設定（TCP 24800）を一括実行します:

   ```powershell
   .\packaging\windows\install-service.ps1
   ```

   アンインストール時は `.\packaging\windows\uninstall-service.ps1` を実行してください。

---

## macOS クライアントのセットアップ概要

macOS では以下の 2 つのバックエンド構成をサポートしています:

1. **LaunchDaemon + Karabiner-DriverKit-VirtualHIDDevice（推奨・ログイン画面対応）**:
   - [Karabiner-DriverKit-VirtualHIDDevice](https://github.com/pqrs-org/Karabiner-DriverKit-VirtualHIDDevice) をインストールし、システム拡張機能を承認します。
   - バイナリと plist を配置します:

     ```bash
     sudo install -m 0755 target/release/netkvm-clientd /usr/local/bin/
     sudo mkdir -p "/Library/Application Support/netkvm"
     sudo netkvm-clientd pair --config-dir "/Library/Application Support/netkvm"

     sudo install -m 0644 packaging/macos/dev.netkvm.clientd.plist /Library/LaunchDaemons/
     sudo launchctl load -w /Library/LaunchDaemons/dev.netkvm.clientd.plist
     ```

2. **LaunchAgent + CGEvent（アクセシビリティ権限ベース）**:
   - VirtualHIDDevice を使わない場合は `packaging/macos/dev.netkvm.agent.plist` を `/Library/LaunchAgents/` に配置し、「システム設定 → プライバシーとセキュリティ → アクセシビリティ」で `/usr/local/bin/netkvm-clientd` を許可します:

     ```bash
     sudo install -m 0644 packaging/macos/dev.netkvm.agent.plist /Library/LaunchAgents/
     launchctl load -w /Library/LaunchAgents/dev.netkvm.agent.plist
     ```

   - macOS 向けに PC の JIS キーボードを使う場合は、ホスト GUI のクライアント詳細設定から **「Super ↔ Cmd」「Ctrl ↔ Cmd」「JIS → Mac 英数・かな」** を有効にすると快適です。
