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

## Linux セットアップ

インストール方法に応じて以下のドキュメントを参照してください:

- **Debian 12+ / Ubuntu / Raspberry Pi OS（`.deb` パッケージ経由・推奨）**: [docs/linux-deb.md](docs/linux-deb.md)
  - `netkvm-clientd` (`amd64`/`arm64`/`armhf`)・`netkvm-hostd` (`amd64`/`arm64`)・`netkvm-gui` (`amd64`/`arm64`) のインストールとローカル `.deb` ビルド手順
- **ソースビルド・直接インストール（systemd / udev 手動配置）**: [docs/linux-manual.md](docs/linux-manual.md)
  - ソースからのビルド、Raspberry Pi (512MB) 向け `musl` クロスビルド、`/usr/local/bin` への手動配置手順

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
