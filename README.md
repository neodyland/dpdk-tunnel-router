# dpdk-tunnel-router

C + DPDK で動く L2/L3 トンネルルーターです。データプレーン（コア）と、
コマンドをコアへ伝えるクライアントを分離しています。

- **core** (`core/`, C11 + DPDK): EAL / NIC / 論理インタフェース / ブリッジ /
  VLAN / FIB / ARP / NDP / トンネルカプセル化 / 外側フラグメントと再組み立て。
- **routerctl** (`rust/routerctl`, Rust): 設定データベースを持たないコマンド
  クライアント。read / configuration モードを持ち、Unix ソケットで 1 行
  コマンドを送ります。candidate はコアが保持します。
- **tunnel-driver** (`rust/tunnel-driver`, Rust): トンネルドライバーを設計する
  ための安全なライブラリ。C データプレーンから `cdylib` としてロードできます。

```
                      routerctl (Rust, stateless)
                              │  Unix socket: "set ..." / "show ..."
                              ▼
                 ┌──────────────────────────────┐
                 │ core (C + DPDK, main lcore)  │
                 │  command parser / config DB  │
                 │  atomic config + persistence │
                 └──────────────┬───────────────┘
                                │ reader gate: immutable runtime snapshot
             ┌──────────────────┼──────────────────┐
             ▼                  ▼                  ▼
        worker 0           worker 1           worker N     (RSS queues)
        RX → L2/L3 → TX    RX → ...           RX → ...
             │                  │                  │
             └──────────┬───────┴──────────────────┘
                        ▼
             DPDK ports / net_null / NIC
```

## 1. 主な機能

| 機能 | 内容 |
| --- | --- |
| EtherIP (RFC 3378) | `encapsulation etherip6`（外側 IPv6 のみ）と `encapsulation etherip`（外側 IPv4/IPv6）。IP protocol 97、EtherIP version 3 |
| トンネルドライバー | C の小さな vtable と Rust の `TunnelDriver` trait。組み込みドライバーに加え、`--plugin` で Rust 製 `.so` を追加可能 |
| オーバーレイ MTU > アンダーレイ MTU | 外側 IPv4 フラグメント / IPv6 Fragment Header を送信時に生成。受信側でワーカーごとに再組み立て。内側 9000 byte を外側 1500 byte で運べる |
| TCP MSS clamping | `tcp-mss auto / none / N`。トンネルを出入りする SYN/SYN-ACK の MSS オプションを双方向で書き換え、TCP チェックサムを再計算 |
| Ethernet ARP / NDP | ARP request/reply、NDP NS/NA、近隣キャッシュ、未解決パケットのキューイング、リンクローカル自動生成 |
| IPv6 autoconf | `address ipv6 autoconf` で RA を受信し、SLAAC アドレスとデフォルトルートを動的にインストール |
| VLAN / Q-in-Q | `vlan-id 10` で `eth0.10`、`vlan-s 100 vlan-c 200` で `eth0.100.200` を作成。802.1ad S-tag + 802.1Q C-tag、L3、ブリッジメンバーに対応 |
| ブリッジ | MAC 学習、フラッディング、エージング。VLAN 子インタフェースやトンネルをメンバーにできる |
| 静的ルート | IPv4/IPv6 の最長一致FIB。再帰的な next-hop 解決に対応 |
| 並列処理 | DPDK RSS + マルチキュー + ワーカー lcore。パケット処理はロックなし、設定は reader gate 付きの不変スナップショット差し替え |
| Ping / traceroute | データプレーン経由の ICMP echo / TTL 増加による経路探索。FIB / ARP / NDP / VLAN を使用 |
| デバッグキャプチャ | `tcpdump start/stop/status` で pcap を取得。物理 RX/TX、トンネル内側 RX/TX、簡易フィルタ、count/snaplen 対応 |
| 永続化 | 正常に適用された設定だけをコアが原子的に保存。クライアントは設定ファイルを書かない |

## 2. ビルド

必要なもの:

- Linux x86_64、C11 コンパイラ、GNU make、pkg-config
- DPDK 23.11 以降（このリポジトリは DPDK 24.11 で確認）
- Rust stable（外部 crate は不要。`cargo` が PATH にない場合は
  `CARGO_REAL=/path/to/cargo make`）

```sh
make            # C core, Rust library, routerctl
make test       # unit tests + live net_null smoke test
```

成果物:

- `build/core/dpdk-tunnel-router`
- `build/rust/release/routerctl`
- `build/rust/release/libtunnel_driver.so`（Rust トンネルドライバープラグイン）

DPDK が標準外の場所にある場合:

```sh
export PKG_CONFIG_PATH=/opt/dpdk/lib/x86_64-linux-gnu/pkgconfig
make DPDK_CFLAGS="$(pkg-config --cflags libdpdk)" \
     DPDK_LIBS="$(pkg-config --libs libdpdk)"
```

## 3. まず NIC なしで動かす

DPDK の `net_null` PMD を使います。root も hugepage も不要です。

```sh
./scripts/run-netnull.sh
# 別端末
./scripts/routerctl show status
./scripts/routerctl show interfaces
```

`run/running.conf` と `run/ctl.sock` が作られます。終了は Ctrl-C です。

手動で起動する場合:

```sh
mkdir -p run
XDG_RUNTIME_DIR=$PWD/run ./build/core/dpdk-tunnel-router \
  --no-huge --no-pci --vdev=net_null0 -l 0-1 -m 512 -- \
  --workers 1 --config run/running.conf --ctl-sock run/ctl.sock
```

`--` より前が EAL、後ろがアプリのオプションです。`--workers N` には
メイン lcore に加えて N 個のワーカー lcore が必要です（例: `-l 0-3` と
`--workers 3`）。

## 4. 実 NIC で動かす

```sh
sudo modprobe vfio-pci
sudo dpdk-devbind.py --status
sudo dpdk-devbind.py --bind=vfio-pci 0000:00:06.0 0000:00:07.0
echo 2048 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages

sudo ./build/core/dpdk-tunnel-router \
  -l 0-3 -a 0000:00:06.0 -a 0000:00:07.0 -- \
  --workers 3 \
  --config config/example.conf \
  --ctl-sock /run/dpdk-tunnel-router.sock
```

DPDK のポートは起動時にすべて初期化されます。Ethernet インタフェースが
1 つもない設定（初回起動やコメントだけの設定ファイル）では、`eth0`, `eth1`, …
が DPDK port 0, 1, … に自動で割り当てられます。既に Ethernet インタフェースが
ある場合は、保存された `set interfaces ethernet <name> port <id>` に従います。
自動作成時は起動ログに `auto-port: eth0 = DPDK port 0` のように表示されます。
`eth<N>` という名前は DPDK port N に自動対応するため、次のコマンドだけでも
インタフェースを作成できます。

```sh
./scripts/routerctl set interfaces ethernet eth0 address 192.0.2.1/24
```

> DPDK は NIC をカーネルから取り上げます。Linux の `ip link` には論理
> インタフェースは現れません。`routerctl show interfaces` で確認してください。

### 4.1 DPDK ポートの初期化に失敗する場合

次のようなログは、EAL が PCI デバイスを見つけたものの、DPDK がそのデバイスを
初期化できなかったことを示します。

```text
eth_virtio_pci_init(): Failed to init PCI device
EAL: Requested device 0000:06:13.0 cannot be used
...
dpdk-tunnel-router: 0 ports
```

確認と復旧:

```sh
# 1. 古い DPDK プロセスがデバイスを掴んでいないか
sudo pgrep -af dpdk-tunnel-router
sudo pkill -f dpdk-tunnel-router
sudo lsof /dev/vfio/* 2>/dev/null || true

# 2. デバイスのドライバを確認
sudo dpdk-devbind.py --status
lspci -k -s 0000:06:13.0

# 3. カーネルドライバ (virtio-pci) から vfio-pci へ戻す
sudo modprobe vfio-pci
sudo dpdk-devbind.py --bind=vfio-pci 0000:06:13.0 0000:06:14.0

# 4. IOMMU が無い環境では no-IOMMU を許可する
cat /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
sudo sh -c 'echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode'

# 5. 再起動
sudo ./run.sh
```

`enable_unsafe_noiommu_mode` は IOMMU なしで VFIO を使うための設定で、
セキュリティ上の制約があります。可能なら IOMMU を有効化してください。

ポートが 1 つも取れない場合、コアは設定変更だけ可能な制御プレーンとして起動
できます。

コア起動オプション（`--` の後）に `--allow-no-ports` を追加してください。
`run.sh` を使う場合は、その行に追記します。

## 5. コマンド

`routerctl` には **read モード**と **configuration モード**があります。
設定の実体（candidate / running）はコアが保持し、CLI はコマンドを送るだけです。

### 5.1 モード

```sh
./scripts/routerctl
router> show status
router> configure
router(config)> set interfaces ethernet eth0 address 192.0.2.1/24
router(config)> set interfaces tunnel tun0 remote 2001:db8:1::2
router(config)> show configuration        # candidate を表示
router(config)> commit                    # running に反映
router(config)> save                      # 設定ファイルへ保存
router(config)> exit
router> show interfaces                   # running を表示
```

対話モードでは上下キーでコマンド履歴、左右キー / Home / End でカーソル移動、
Backspace / Delete で編集できます。Ctrl-L で画面クリア、Ctrl-C で入力中の
行をキャンセル、Ctrl-D で終了します。履歴は CLI セッション内で保持されます。

- **read モード** (`router>`): `show` / `help` / `configure` / `exit`。
  `set` / `delete` / `commit` / `save` / `discard` は拒否されます。
- **configuration モード** (`router(config)>`): `set` / `delete` / `del` で
  candidate を編集します。
  - `commit`: candidate を検証し、running のデータプレーンへ反映
  - `save`: 現在の running を `--config` のファイルへ原子的に保存
  - `read` / `exit` / `end` で read モードへ戻ります。
- `discard` / `rollback` で candidate を running に戻します。
- 未 commit の candidate、または commit 後未 save の running がある状態で
  `exit` / `end` / `quit` / `read` すると拒否されます。
  `commit` と `save` を済ませるか、`discard` してから抜けてください。
- configuration モードの `show configuration` / `show interfaces` は
  candidate を表示します。`show running-config` は現在の running を表示します。
  `show route <IPv4|IPv6>` は最長一致の経路詳細、`show routes` /
  `neighbors` / `bridge` / `statistics` などの運用表示は running の
  データプレーンを参照します。
- candidate は制御セッション（Unix ソケット接続）ごとにコアが保持します。
  切断すると未保存の candidate は破棄されます。
- コア起動時に `--no-persist` を指定した場合、`commit` は running に反映しますが
  `save` は利用できません。
- 別セッションが先に `commit` した場合、古い candidate の `commit` は競合として
  拒否されます。`discard` してから編集し直してください。`save` は現在の
  running を保存するため、別セッションの commit 結果を保存できます。

### 5.2 ワンショット / バッチ

読み取り専用のワンショット:

```sh
./scripts/routerctl show status
./scripts/routerctl show interfaces
```

`set` / `delete` / `del` をワンショットで渡した場合は、互換性のため
「configure → 編集 → commit → save → exit」を 1 トランザクションとして実行します。

```sh
./scripts/routerctl set interfaces ethernet eth0 address 192.0.2.1/24
```

ファイルは 1 つの candidate トランザクションとして適用されます。途中の
コマンドが失敗した場合は discard され、running と設定ファイルは変わりません。

```sh
./scripts/routerctl --file config/example.conf
```

### 5.3 パケットキャプチャ (tcpdump)

read モード・configuration モードのどちらからでも、デバッグ用の pcap
キャプチャを開始できます。`tcpdump` と `capture` は同じコマンドです。

```text
tcpdump start [interface <name>|any] -w <file>
              [-d rx|tx|both] [-s <64..16384>] [-c <count>]
              [filter <expression>]
tcpdump stop
tcpdump status

# start は省略可能（tcpdump 風）
tcpdump -i <name|any> -w <file> [-d ...] [-s ...] [-c ...] [filter ...]
```

例:

```sh
# 物理ポート eth0 の RX/TX を 100 パケット取得
./scripts/routerctl tcpdump start interface eth0 -w /tmp/eth0.pcap -c 100

# トンネル tun0 の内側フレームだけを取得
./scripts/routerctl tcpdump start interface tun0 -w /tmp/tun0.pcap -d both

# TCP 443 のみ
./scripts/routerctl tcpdump start interface any -w /tmp/tcp443.pcap \
  filter "tcp port 443"

./scripts/routerctl tcpdump status
./scripts/routerctl tcpdump stop
```

- pcap は Ethernet (DLT_EN10MB) 形式です。`tcpdump -r` / Wireshark で読めます。
- 取得点:
  - 物理インタフェースの RX: 受信直後（VLAN タグを含む）
  - VLAN 子インタフェース (`eth0.10`): タグを外した後のフレーム
  - トンネルインタフェースの RX: 外側をデカプセルした後の内側 Ethernet
  - トンネルインタフェースの TX: カプセル化前の内側 Ethernet
  - 物理インタフェースの TX: カプセル化・外側フラグメント後の実際の送信フレーム
  - `any` は上記すべて（トンネルでは外側と内側の両方）を取得します。
- フィルタは次の語を空白区切りで AND します。`and` は省略可能です。
  - `ip`, `ip6`, `arp`
  - `tcp`, `udp`, `icmp`, `icmp6`
  - `host ADDR`, `src host ADDR`, `dst host ADDR`
  - `port N`, `src port N`, `dst port N`
  - `vlan ID`
  - `ether host MAC`
  - `or` は未対応です。`filter` は行の最後に置いてください。
- `count` に達すると自動停止します。`stop` で明示停止もできます。
- パケットはワーカーからリングバッファ経由で main lcore がファイルへ書きます。
  ディスク I/O はデータプレーンのワーカーをブロックしません。
- `-w` の相対パスは `routerctl` を実行したディレクトリ基準で絶対パスに変換されます。
  pcap を書き込むのはコアプロセスなので、コアの実行ユーザーが書き込めるパスを指定してください。
- キャプチャ中にリングがあふれた場合は `drops` に計上されます。

### 5.4 ping

データプレーン経由で ICMP echo request を送信します。通常の FIB、ARP/NDP、
VLAN、トンネルのアンダーレイ経路が使われます。

```sh
./scripts/routerctl ping 192.0.2.1
./scripts/routerctl ping 2001:db8::1 count 2
./scripts/routerctl ping 198.51.100.2 count 3 interface eth1
./scripts/routerctl ping fe80::1 interface eth0
```

```text
ping <IPv4|IPv6> [count N] [timeout MS] [size BYTES]
     [source ADDR] [interface IF]

count      1..64 (default 4)
timeout    100..10000 ms per reply (default 1000)
size       8..1400 ICMP payload bytes (default 56)
source     local source address
interface  Ethernet/VLAN egress
```

`interface` は link-local IPv6 や、FIB を使わず特定ポートへ送る場合に指定します。
ping は running（commit 済み）の FIB / インタフェースを使います。

応答があった場合は、iputils と同じ形式で RTT の統計を出力します。ルーター側
（データプレーン経由）と、ルーターの下にぶら下がるホスト側で同じ宛先を測れば、
遅延がルーターの上流か下流かを切り分けられます。

```text
--- 2404:7a81:920:9600::c179 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss
rtt min/avg/max/mdev = 13.788/56.681/144.056/38.113 ms
```

`show route` / `show route all` / `show routes` は全経路を一覧表示します。
`show route <IPv4|IPv6|prefix>` は最長一致した経路のプレフィックス、種別、
via、egress、解決済み next-hop を表示します。

```text
Destination: 203.0.113.5
Matched prefix: 203.0.113.0/24
Route type: static
Via: 10.0.0.254
Egress: eth1 (ifindex 1)
Next-hop: 10.0.0.254
```

`show neighbors` は ARP/NDP エントリに加えて、ブリッジの L2 MAC テーブルも
表示します。

```text
IPv4 neighbors:
eth0  192.0.2.2  lladdr aa:bb:cc:dd:ee:ff reachable age 120ms pending 0

MAC table (bridge forwarding):
bridge br0  mac aa:bb:cc:dd:ee:ff  port eth0  age 120ms
```

### 5.5 traceroute

TTL / Hop Limit を増やしながら ICMP echo request を送り、途中の
ICMP Time Exceeded と宛先の Echo Reply からホップを表示します。

```sh
./scripts/routerctl traceroute 192.0.2.1
./scripts/routerctl traceroute 2001:db8::1 max-hops 20 probes 2
./scripts/routerctl traceroute 198.51.100.2 interface eth1
```

```text
traceroute <IPv4|IPv6> [max-hops N] [probes N] [timeout MS] [size BYTES]
           [source ADDR] [interface IF]

max-hops  1..64 (default 30)
probes    1..5 per hop (default 3)
timeout   100..10000 ms per probe (default 1000)
size      8..1400 ICMP payload bytes (default 32)
source    local source address
interface Ethernet/VLAN egress
```

出力例:

```text
traceroute to 198.51.100.2, 30 hops max, 32 byte packets
 1  192.0.2.254                            0.421 ms  0.398 ms  0.412 ms
 2  198.51.100.2                           1.203 ms  1.188 ms  1.201 ms
Trace complete.
```

TTL 応答がないホップは `*` と表示されます。

### 5.6 設定コマンド

```text
set interfaces tunnel <Tunnel name> remote <IPv4 / IPv6>
set interfaces tunnel <Tunnel name> local-address <IPv4 / IPv6>
set interfaces tunnel <Tunnel name> local-interface <IF name>
set interfaces tunnel <Tunnel name> mtu <mtu>
set interfaces tunnel <Tunnel name> encapsulation <etherip6 / etherip>
set interfaces tunnel <Tunnel name> tcp-mss <auto / none / N>
set interfaces tunnel <Tunnel name> address <prefix / ipv6 autoconf>

set interfaces ethernet <ethernet name> port <DPDK port ID>   # 拡張
set interfaces ethernet <ethernet name> address <prefix / ipv6 autoconf>
set interfaces ethernet <ethernet name> mtu <mtu>
set interfaces ethernet <ethernet name> vlan-id <VLAN ID> address <prefix|ipv6 autoconf>
set interfaces ethernet <ethernet name> vlan-id <VLAN ID> mtu <mtu>
set interfaces ethernet <ethernet name>.<VLAN ID> address <prefix|ipv6 autoconf>  # alias
set interfaces ethernet <ethernet name> vlan-s <S-tag> vlan-c <C-tag> address <prefix|ipv6 autoconf>
set interfaces ethernet <ethernet name> vlan-s <S-tag> vlan-c <C-tag> mtu <mtu>
set interfaces ethernet <ethernet name>.<S-tag>.<C-tag> address <prefix|ipv6 autoconf>  # alias

set interfaces bridge <Bridge name> children <Interface name>
set interfaces bridge <Bridge name> mtu <mtu>

set protocols static route <IPv4/IPv6 prefix> via <same-family next-hop>
```

補足:

- `set interfaces ethernet eth0 ...` のように `eth<N>` を指定すると、未作成でも
  DPDK port N に自動で割り当てて作成します。任意名を使う場合は
  `set interfaces ethernet <name> port <id>` で明示してください。
- `address` は CIDR を受け付けます。ホストビットは保持されます
  （`192.0.2.1/24` はそのまま。FIB に入る connected route は
  `192.0.2.0/24`）。
- `ipv6 autoconf` は RA の Prefix Information Option（A フラグ）から
  SLAAC アドレスを作り、RA 送信元へのデフォルトルートを入れます。
  VLAN 子でも同じで、タグ付き RA を受信すると VLAN に SLAAC アドレスと
  デフォルトルートをインストールします。
- `vlan-id` は `<ethernet>.<vid>` という VLAN 子インタフェースを作ります。
  子は `set interfaces ethernet eth0.10 ...` のように直接指定することもできます。
- VLAN 子でも IPv4/IPv6 の静的アドレスと `address ipv6 autoconf` が使えます。
  VLAN タグ付きの RA を受信すると、その VLAN に SLAAC アドレスと
  デフォルトルートをインストールします。
- Q-in-Q は 802.1ad の S-tag と 802.1Q の C-tag を二重に付与します。
  インタフェース名は `eth0.<S>.<C>`、直接指定も可能です。

```sh
set interfaces ethernet eth0 vlan-s 100 vlan-c 200 address 192.168.200.1/24
set interfaces ethernet eth0.100.200 address ipv6 autoconf
```

- 受信時は S-tag / C-tag の両方が設定と一致する場合だけ Q-in-Q 子として
  タグを終端します。
- ブリッジの children は L2 インタフェース（Ethernet / VLAN / Tunnel）です。
  L3 アドレスを持つインタフェースはブリッジメンバーにできません。
- `tcp-mss auto` はアンダーレイ MTU から外側ヘッダー、内側 Ethernet ヘッダー、
  内側 IP/TCP ヘッダーを引いた値にクランプします。`none` で無効、数値で固定です。
  クランプはトンネルに入る SYN と、トンネルから出る SYN-ACK の両方に適用します
  （片方向だけだと、大きい MTU 側のホストが広告した MSS を相手がそのまま使い、
  アンダーレイで全パケットをフラグメントすることになります）。
- 新規トンネルの `encapsulation` 省略時は `etherip`（IPv4/IPv6 両対応）です。
  コマンドの順序に依存せず `remote` を先に設定できます。
- 静的ルートの next-hop はルートと同じアドレスファミリである必要があります。
  再帰 next-hop も解決します（解決できない場合は FIB に残りますが転送不可）。

削除:

```text
delete interfaces ethernet <name> [vlan-id <vid>] [address <prefix>]
delete interfaces tunnel <name> [address <prefix>]
delete interfaces bridge <name> [children <ifname>]
delete protocols static route <prefix>
```

表示:

```text
show configuration
show interfaces [name]
show route [IPv4|IPv6|all]
show routes
show neighbors
show bridge
show statistics
show tunnels
show drivers
show status
show version
help
```

configuration モードの `set` / `delete` は candidate だけを更新します。
`commit` 時に candidate の検証、FIB 構築、データプレーンへの一括反映を
行います。`save` 時に running を設定ファイルへ原子的に更新します
（一時ファイル + `rename()`）。commit 失敗時は running を変更しません。
save 失敗時は running を維持したままエラーを返します。
ワンショットの `set` / `delete` と `--file` は、commit と save までを自動で
1 トランザクションとして実行します。

### 5.7 コンテキストヘルプ

`?` をコマンドの末尾に付けると、その位置で使える構文・現在値・例を表示します。

```text
router> ?
router> set ?
router> set interfaces ?
router> set interfaces ethernet eth1 ?
router> set interfaces ethernet eth1 address ?
router> set interfaces tunnel tun0 ?
router> set protocols static route ?
router> show ?
router> tcpdump ?
router> ping ?
router> traceroute ?
```

`help <path>` でも同じ内容を表示できます。

```text
router> help set interfaces ethernet eth1
```

configuration モードでは candidate の現在値を、read モードでは running の
現在値を表示します。

シェルからワンショットで渡す場合、`?` はシェルのワイルドカードなので
クォートしてください。

```sh
./scripts/routerctl set interfaces ethernet eth1 '?'
./scripts/routerctl '?'
```

## 6. トンネル

### 6.1 EtherIP6 / EtherIP

```sh
# 外側 IPv6、内側 Ethernet、オーバーレイ MTU 9000
routerctl set interfaces tunnel tun0 encapsulation etherip6
routerctl set interfaces tunnel tun0 local-address 2001:db8:1::1
routerctl set interfaces tunnel tun0 remote 2001:db8:1::2
routerctl set interfaces tunnel tun0 local-interface eth0
routerctl set interfaces tunnel tun0 mtu 9000
routerctl set interfaces tunnel tun0 tcp-mss auto
routerctl set interfaces tunnel tun0 address 10.0.0.1/30
```

`local-address` を省略した場合は `local-interface` 上の同じファミリの
アドレスから送信元を選びます。`local-interface` はアンダーレイの出力
インタフェース（Ethernet / VLAN）を固定します。省略時は remote への FIB
ルートで決まります。

複数のアンダーレイインタフェースが RA などで default route を持つ場合、
`local-interface` 付きトンネルはそのインタフェース自身の default route を
使います。別インタフェースの default route に引きずられて、誤った
next-hop を固定インタフェースから送ることはありません。

反対側は local/remote を入れ替えてください。`etherip6` は外側 IPv6 のみ、
`etherip` は外側 IPv4/IPv6 の両方を受け付けます。

### 6.2 オーバーレイ MTU がアンダーレイ MTU を超える場合

例: 内側 9000 byte、アンダーレイ 1500 byte。

1. トンネルドライバーが外側 IP + EtherIP ヘッダーを付加（約 9042 byte）。
2. アンダーレイ出力インタフェースの MTU を超えるため、IPv4 なら IP
   フラグメント、IPv6 なら Fragment Header を付けて分割。
3. 受信側は IP protocol 97 の外側フラグメントをワーカーごとに再組み立てし、
   完全な外側パケットにしてから EtherIP をデカプセル。
4. 再組み立て後の内側フレームを通常の L2/L3 パスへ渡す。

再組み立ての制限:

- 1 パケット最大 16384 byte（オーバーレイ MTU 9000 + 外側ヘッダーを収容）。
- 断片の重なりは拒否（IPv6 RFC 5722 に合わせて厳格）。
- タイムアウト 10 秒。
- フラグメントは RSS により同じフローが同じワーカーキューに届く前提です。
- 外側 IPv6 の拡張ヘッダーは Fragment Header 直前までのみ対応します。

### 6.3 新しいトンネル種別の追加

C の組み込みドライバーは `struct tr_tnl_driver` の vtable、Rust は
`TunnelDriver` trait を実装します。Rust の `cdylib` を
`--plugin build/rust/release/libtunnel_driver.so` で読み込むと、
`set interfaces tunnel ... encapsulation <name>` で選択できます。

詳しくは [docs/tunnel-drivers.md](docs/tunnel-drivers.md) と
[rust/tunnel-driver/examples/gre.rs](rust/tunnel-driver/examples/gre.rs)
を参照してください。

### 6.1 VRF / アンダーレイ分離

アンダーレイ用の VRF を作成し、Ethernet/VLAN を割り当てます。
トンネルの外側経路は `local-interface` の VRF で解決し、内側（オーバーレイ）は
指定しなければ main（global）のままです。

```text
set interfaces vrf NGN

# eth1 はアンダーレイ専用 VRF
set interfaces ethernet eth1 vrf NGN

# トンネルは local-interface だけ指定。アンダーレイは NGN、
# オーバーレイは main（global）になる
set interfaces tunnel tun0 local-interface eth1
set interfaces tunnel tun0 remote 2001:db8:100::2

# NGN 側の経路
set protocols static route 0.0.0.0/0 via 192.0.2.1 vrf NGN
```

トンネルを明示的に別 VRF に置く場合:

```text
set interfaces tunnel tun0 underlay-vrf NGN   # 外側
set interfaces tunnel tun0 vrf BLUE           # 内側（オーバーレイ）
```

`underlay-vrf` を省略した場合は `local-interface` の VRF を継承します。
`vrf` を省略したトンネルのオーバーレイは main（global）です。

確認:

```text
router> show vrf
router> show route vrf NGN
router> show tunnels
```

`show tunnels` には次のように出ます。

```text
tun0 ... underlay eth1
  underlay-vrf NGN
  underlay-route: eth1 via fe80::1
```

- VRF の FIB は、その VRF に属するインタフェースの connected route と、
  `vrf <name>` 付きの static route から構築されます。
- `local-interface` とトンネルの `vrf` は同じである必要はありません。
  外側は local-interface の VRF、内側はトンネルの `vrf` です。
- VRF のインタフェースは global FIB から除外されます。通常の L3 転送も
  VRF 単位にしたい場合は、VRF ingress の拡張が必要です。今回の実装は
  トンネルアンダーレイの分離を目的としています。

## 7. ARP / NDP / IPv6 autoconf

- Ethernet / VLAN / Tunnel の各 L3 インタフェースに MAC を割り当てます。
  Ethernet は NIC の MAC、VLAN は親の MAC、Tunnel は名前から生成した
  ローカル管理 MAC です。
- IPv4: ARP request に応答し、送信元を学習します。next-hop が未解決なら
  パケットをキューに積み、ARP request をレート制限付きで送ります。
- IPv6: リンクローカルアドレスを自動生成し、NS に NA で応答します。
  next-hop 未解決時は NS を送り、NA で学習後にキューをフラッシュします。
- `address ipv6 autoconf` のインタフェースは起動時に Router Solicitation を
  送り、RA の prefix / router lifetime を取り込みます。RA の有効期限が
  切れると動的アドレスとデフォルトルートを削除します。
- ルーター自身は RA を送信しません（ホスト側 SLAAC のみ）。

## 8. 並列処理と設定反映

- `--workers N` で N 個のワーカー lcore を起動します。
- 各 DPDK ポートに N 本（PMD の上限、mbuf プールの上限まで）の RX/TX キューを
  作り、**ワーカー 1 つが 1 本を担当**します。RSS が使える PMD ではゲスト内で、
  `net_virtio` などではホスト側でフローを分散します（いずれも**フロー単位**）。
- PMD が提供するキューペア数より `--workers` が多い場合、キューを持てない
  ワーカーは起動せず、実数に合わせます:

  ```text
  workers: 5 requested but only 4 queue pairs are available; starting 4 workers
  ```
- 設定は不変の `struct tr_runtime` として構築し、一括差し替え。
  パケット処理は per-worker の reader flag と writer gate だけを使い、
  通常の RX/TX パスでは `rwlock` を取得しません。設定変更時は writer が
  reader の drain を待ってから旧 runtime を解放します。
  `show` や設定コピーなどの制御処理は引き続き `rt_lock` で保護します。
- 近隣キャッシュ・MAC 学習テーブルはバケット単位の spinlock、フラグメント
  再組み立てはワーカーごとの独立コンテキストです。
- 設定変更時は近隣 / MAC テーブルをクリアし、古いバインディングを残しません。
- PMD が RSS を広告しない場合（`net_virtio` で `VIRTIO_NET_F_RSS` が無い場合など）
  は、RSS 設定を行わずに**キュー数はそのまま使います**（`--no-rss` を付けると、
  PMD が RSS を広告していても同じ動作になります）。virtio-net のホスト側
  （tun/tap multiqueue。Proxmox VE の `mq=on`）はフローの対称ハッシュでキューを
  選び、キューペアごとに vhost スレッドが付くため、RSS が無くてもフローは分散
  します。分散しなかった場合は従来と同じくワーカー 1 つが処理します（キューが
  余るだけで、挙動は変わりません）。起動ログに
  `port N: RSS not advertised; using M queues and relying on device/host flow
  steering` を表示します。単一フロー（速度測定 1 本など）は 1 キューに載るため、
  この場合マルチキューでは分散しません。

### 8.1 性能最適化

- RX バースト 64 パケット単位で処理。パケットパスから `rwlock` を排除し、
  per-worker reader flag と writer gate で runtime を差し替え
- VLAN は親スロット + VLAN ID のハッシュで子スロットを直接取得（名前検索なし）
- トンネルは outer remote アドレスのハッシュで候補を絞り込み
- ローカルアドレス判定は、アドレス数が 2 以下なら線形走査、それ以上は
  `(if_slot, address)` ハッシュで O(1)。キャッシュ用のハッシュは FNV ではなく
  1 回の乗算（IPv6 は 4 語）で計算します
- データプレーンの時刻とキャプチャ有効判定は RX バースト先頭で 1 回だけ取得し、
  バースト内の全パケットで共有（近隣の aging / 要求間隔 / 再組み立てタイムアウト /
  MAC aging はいずれもミリ秒精度なので挙動は変わりません）
- 16 bit checksum は 32 bit ロード + byte swap で 4 バイトずつ畳み込み。
  IPv4 ヘッダ（20 byte）で約 3 割、フルサイズセグメントで数倍高速
- 転送時の IPv4 ヘッダ checksum は、TTL の減算で変化した 16 bit 語だけを
  RFC 1624 の式で差分更新（ヘッダ全体の再計算をしない）
- checksum のプリミティブ、`tr_ip_equal()`、`tr_mac_is_multicast()` は
  ヘッダの `static inline` に置き、呼び出し側で定数長のループを展開
- VLAN タグの判定は 1 パケット 1 回だけ行い、結果を下位の処理へ渡す
- CPU ごとの経路キャッシュと近隣キャッシュ（512 entries、2 秒 TTL）で
  FIB トライ / ARP・NDP テーブルのロックを省略。IPv4 経路キャッシュは 1 エントリ
  16 byte（宛先アドレス + プレフィックス長 + ルートポインタ）の 1024 entries で
  16 KiB。L1 に収まるため、ヒットは乗算 1 回とロード 1 回で解決します
- 経路キャッシュは runtime の世代が変わったときだけワーカーがテーブルを
  クリアします（エントリごとに世代を持つ代わりに、毎パケットの比較を 1 回に）
- TX はワーカーごと・ポートごとに最大 32 パケットをバッチし、
  `rte_eth_tx_burst()` を 1 回で発行
- Rust の EtherIP ドライバは IPv4 外側ヘッダをローカル配列で組み立ててから
  1 回でコピーします（ゼロ埋め＋バラバラのバイト書き込みを回避）。実測
  encap 37.5 → 30.0 cyc/pkt（1500 byte フレーム、best of 7 × 4 回の中央値）。
  IPv6 側と checksum の 4 バイト畳み込みは同条件で改善しなかったため元のまま。
- 制御プレーンの送信（ping / ARP / NDP / RA・RS / ICMP エラー）はワーカーの
  バッチに入れず、ポートごとに確保した専用 TX キューへ即時送信します。DPDK の
  TX キューは単一スレッドからしか駆動できないためで、PMD が余分なキューを
  用意できない場合はキュー 0 を共有します（ワーカーのバッチ経路はそのまま）
- TX 統計はワーカーごとのアキュムレータに集約。出力インタフェースが変わった
  ときとバースト末尾にだけ汎用配列へ畳み込むので、パケットごとの atomic 加算・
  dirty ビットマップ更新が不要
- 出力インタフェースは runtime 構築時に作る `iface_ptrs` で引き、ホットパスでは
  解決済みポインタを下位関数へ引き渡し（1 パケットあたりの `rt_iface()` が 5 回
  → 2 回）
- 転送・next-hop 解決・L2 送出の小さなヘルパーは強制インライン化し、パケット
  あたりの prologue / epilogue を削減
- IPv4 ヘッダ checksum の検証は、オプションなし（20 byte）専用にアンロールした
  `tr_ip4_cksum_ok()` を使う
- IPv4 断片化のスローパス（128 個のフラグメント記述子 = 2 KiB のスタック）を
  別関数に分離し、通常の転送パスのスタックフレームを縮小
- トンネルの外側 IPv6 フローラベルは**内側フローごとに安定**（RFC 6437）。
  以前は毎パケット乱数だったため、ECMP する上流では同一フローが経路分散して
  順序入れ替えが起こり得ました。IPv4 外側の IP ID は逆に**パケットごとに
  変える**必要がある（経路で断片化されたときの取り違え防止）ので、ワーカー
  ごとのカウンタで払い出します（共有 atomic なし）。
- 断片 ID はパケットごとに一意（再組み立ての取り違え防止）。外側断片化の統計は
  1 パケット 1 回の加算に集約。
- 再組み立ては断片ごとの `bitmap` 全走査を廃止（重なり拒否と重複無視があるため
  被覆バイト数は長さの和で求まる）し、16 KiB の作業バッファをパケット間で再利用。
  9000 byte パケット（7 断片）で **57,000 → 3,000 cyc/pkt（-95%）**
  （`make -C core reasmbench-run`）。
- 完成パケットは **mbuf に直接組み立て**ます（`tr_reasm4/6_input_mbuf`）。断片は
  最初から mbuf のヘッダ後ろに書かれ、完成時はヘッダを埋めて長さを確定するだけ。
  従来は `malloc` バッファへ 1 回、mbuf へもう 1 回（9 KiB を 2 回）コピーし、
  `malloc`/`free` と `pkt_alloc` も伴っていました。9000 byte パケット（7 断片）で
  **2,400 → 1,475 cyc/pkt（-38%、`make -C core reasmbench-run`）**。16 KiB の
  作業バッファも不要になり、エントリあたりのメモリも削減。
- 近隣テーブルは 64 バケット × 8 エントリの有界探索（最悪 8 件、実測 44 → 77
  cyc/call）で、per-worker キャッシュ（512 エントリ、2 秒 TTL）が前段にあるため
  パケットパスでは原則ヒットします。**バケット探索の最適化は不要**と判断
  （`make -C core neighbench-run`）。
- bridge MAC テーブルは 64 バケット × 4 エントリ。lookup 35〜45、learn 41〜45
  cyc/call で、コストの大半はバケットの spinlock。MAC ハッシュを 6 byte 一括読み +
  乗算に変えても差はノイズ（中央値 39.0 → 39.5 / 44.2 → 43.5）だったため採用せず。
- TX バッチは net_null で実測: batch 1 = 111、8 = 52、16 = 58、32 = 56、64 = 76
  cyc/pkt。**現在の 32 は最適域で、64 にすると逆に遅い**ため変更せず
  （`make -C core txbench-run`）。
- 断片化は mbuf に直接書き込みます（`tr_frag4_mbufs` / `tr_frag6_mbufs`）。
  従来は断片ごとに `malloc` → ヘッダ+ペイロードをコピー → mbuf へもう一度
  コピー → `free` でしたが、ヒープ確保と 1 回のコピーを削除。9000 byte →
  1500 byte の分割で 45〜65% 高速（`make -C core fragbench-run`）。
- さらに**最初の断片は元の mbuf をそのまま使います**（`tr_frag*_mbufs_reuse`、
  ゼロコピー）。IPv6 はフラグメントヘッダ 8 byte を、ヘッダを 8 byte 後方へ
  ずらして確保するのでペイロードは動きません。2 断片で 35〜37%、7 断片で
  10〜14% 高速（同ベンチ）。
- 断片送信時の next-hop 解決は**パケットごとに 1 回**（`send_outer_frame_mac`）。
  従来は断片ごとに近隣キャッシュを引いていました。未解決時のみ従来どおり
  断片ごとにキュー＋ARP/NDP 要求を行います。
  TCP MSS クランプはフレーム単位の純関数に分離し、TCP 以外を先頭で棄却
  （非 TCP で約 17〜19 cyc/pkt、SYN の書き換えで約 60〜63 cyc/pkt）
- トンネル経路から毎パケットの `tr_random_u32()`（共有 atomic）を削除
  （実測 約 10〜11 cyc/pkt）。キャプチャ停止中のタップ呼び出しも l2_emit と
  同じくバースト単位の判定で省略
- 転送時の宛先 MAC は next-hop 解決時に書かれるので、事前のゼロクリアを削除
- RX バーストは長さ集計とパケット処理を 1 パスに統合
- キャプチャ停止中は RX バーストごとの active 判定だけを行い、
  パケットごとの tap 呼び出しを省略
- RX バースト内で次の mbuf をプリフェッチ
- コアの C コンパイルを `-O3`（DPDK の `-march=native` と併用）
- PMD が対応している場合は RX checksum offload を有効化し、
  IPv4 header checksum のソフトウェア検証を省略
- 全ポートが対応している場合のみ IPv4 TX checksum offload を有効化
- バインド済みポートだけをポーリングする active port リストと、
  アイドル時の adaptive polling（busy poll → sleep）
- 経路・近隣キャッシュは runtime generation で自動無効化。設定変更後は
  古いエントリを使いません。
- FIB は per-worker 経路キャッシュでヒット時 O(1)。コールドパスはビットトライの
  ままです。`rte_lpm` / `rte_lpm6` への置換は、ルートメタデータ（connected /
  recursive next-hop / route_id）の保持と、EAL なしで動く FIB テストの
  都合から今回は見送りました。
- TX checksum offload は全ポートが `RTE_ETH_TX_OFFLOAD_IPV4_CKSUM` を
  広告する場合のみ有効化します。RX checksum offload は VLAN タグを保持し、
  転送パスで L4 checksum を検証しないため有効化していません。

Rust ドライバのマイクロベンチマーク（encap / decap の cyc/pkt）:

```sh
scripts/cargo.sh build --release --example driver_bench -p tunnel-driver
./build/rust/release/examples/driver_bench
```

再組み立て・テーブル探索・TX バッチのマイクロベンチマーク:

```sh
make -C core reasmbench-run    # 再組み立て（malloc 版 / mbuf 直接組み立て版）
make -C core neighbench-run    # 近隣テーブルと bridge MAC テーブル
make -C core txbench-run       # TX バッチサイズごとの cyc/pkt（net_null）
```

断片化のマイクロベンチマーク（underlay 1500 / overlay 9000 など）:

```sh
make -C core fragbench-run
# Fragmentation: old (malloc + copy) vs new (mbuf direct), cycles per packet
# MSS clamp: frame level cost of the fast reject and of the rewrite
```

簡易ベンチマークを実行できます。

```sh
make bench
```

1 ワーカー、ARP 解決済みの IPv4 フォワーディングを合成パケットで処理する
ベンチです。NIC 性能ではなく、エンジン本体のコストを確認するためのものです。

- `single`: 1 パケットずつ `tr_engine_input()` を呼ぶ（パケット生成込み）
- `burst`: 32 パケットずつ `tr_engine_input_burst()` を呼ぶ
  （ワーカーループと同じ形。パケット生成込み）

各モードを 5 ラウンド交互に実行し、最良ラウンドを表示します。共有・仮想化
環境ではコア周波数やハイパーバイザーの steal time で数十 % 変動し wall-clock の
Mpps が比較に使えないため、不変 TSC で計測した `cyc/pkt`（1 パケットあたりの
TSC サイクル）を主指標にしています。ビルド間の比較はこの値で行ってください。

共有ホストでは 1 ラウンドが外乱で数倍に伸びることがあるため、`TR_BENCH_ROUNDS`
でラウンド数を増やし、「N ラウンドの最良値」を比較するのが再現性の高い方法です
（A/B の両側で同じ値を使うこと）。

```sh
TR_BENCH_ROUNDS=25 make bench
```

さらに分解能が必要な場合は、開発用の 2 つのツールを使います。

```sh
# SIGPROF サンプリングによる関数別プロファイル（perf が使えない環境向け）
make -C core prof
TR_PROF_ROUNDS=60 TR_PROF_SAMPLE=1 make -C core prof-run | core/bench/prof_symbolize.py

# 同一プロセス内で 2 つの engine.c を数十 ms 単位で交互実行する A/B
make -C core ab AB_BASELINE=/path/to/reference/engine.c
TR_AB_BLOCKS=1000 ./build/core/engine_ab     # 32M パケット/変種、B/A 比を表示
```

`engine_ab` は参照実装を `-include bench/engine_v2_rename.h` で別名コンパイルして
同じプロセスにリンクし、ブロック単位（32k パケット）で A/B を交互に実行します。
プロセスを分けた比較では外乱の位相がずれて ±10% 以上ばらつきますが、この方法なら
同じ時間窓を共有するため **±1%** 程度で比較できます。

同じホスト・同じベンチでの今回の改善（1 コア、DPDK 24.11.8、gcc 13.3、
Xeon E5-2690 v4 / KVM）。「変更前」は本節の最適化を適用する前のリビジョンです。

| 指標 | 変更前 | 変更後 | 差分 |
| --- | --- | --- | --- |
| burst `cyc/pkt`（25 ラウンドの最良、6 回の中央値） | 298 | 258 | -13% |
| burst `cyc/pkt`（同一プロセス A/B、32M パケット/変種） | — | — | -12% |
| burst `cyc/pkt`（パケット生成コスト約 74 cyc/pkt を除いたエンジン本体） | — | — | -16% |
| single `cyc/pkt`（同一プロセス A/B、1 パケット API） | — | — | -3% |
| burst スループット換算（TSC 2.6 GHz、258 cyc/pkt から） | 8.7 Mpps | 10.1 Mpps | +15% |

同一プロセス A/B での段階ごとの差（累積）:

| 変更 | B/A | 寄与 |
| --- | --- | --- |
| TX 統計のアキュムレータ化 + 小さなアクセサのインライン化 | 1.03 | 約 -3.5% |
| IPv4 経路キャッシュの 16 byte 化（40 KiB → 16 KiB） | 1.10 | 約 -6.5% |
| 解決済みインタフェースポインタの引き渡し | 1.12 | 約 -2% |
| `iface_ptrs` + `is_local_if` インライン化 | 1.13 | 約 -1% |
| IPv4 ヘッダ checksum 検証のアンロール化、ゼロクリア削除 | 1.14 | 約 -1% |
| next-hop → L2 送出チェーンのインライン化 | 1.15 | 約 -1% |
| RX バーストの 1 パス化 | 1.16 | 約 0% |

`engine_bench` はパケット生成（mempool alloc + 64 byte コピー + free）を含むため、
その床値は約 74 `cyc/pkt` です。エンジン本体の差は上の「エンジン本体」行の通り
です。single は 1 パケットごとに時刻取得・runtime gate・統計の畳み込みが入る
1 パケット API の性質上、改善幅が小さくなります（本番のワーカーループは burst API を
使います）。

### 8.2 ドロップの内訳

`show statistics` の `drops` は合計だけでなく、どの検査で捨てたかの内訳も
表示します。合計は内訳の和と一致します。

```text
eth1              8762397          0    1112013 3402675689 ...
  drops: rx-mac 2013, no-tunnel 1110000
```

| 理由 | 意味 |
| --- | --- |
| `rx-short` | 14 byte 未満のフレーム、切り詰められたフレーム |
| `rx-mac` | 宛先 MAC が自分でもマルチキャストでもない |
| `rx-type` | 扱わない EtherType / L4 プロトコル |
| `rx-cksum` | IPv4 ヘッダチェックサム不一致 |
| `rx-malformed` | バージョン・長さ・フラグメントヘッダー不正 |
| `no-route` | 経路なし、または使用できる出力インタフェースなし |
| `mtu` | 出力フレームがインタフェース MTU を超過 |
| `df` | DF セットで出力 MTU 超過（ICMP frag needed を返却） |
| `ttl` | TTL / hop limit 切れ |
| `neigh` | next-hop 未解決でキュー（8 パケット）が満杯 |
| `frag` | フラグメント生成失敗、ヘッドルーム不足、mbuf 不足 |
| `tunnel` | トンネル未確立、カプセル化/デカプセル化失敗 |
| `no-tunnel` | 外側パケットに一致するトンネルがない |
| `bridge` | ブリッジメンバー不一致、ブリッジ MTU 超過 |
| `tx-full` | 出力ポートの TX リングに空きがなく、PMD に渡せなかった |
| `other` | 上記以外 |

インタフェース行の下に出る補助カウンタの意味は次のとおりです。

| 表示 | 意味 |
| --- | --- |
| `decapped` | トンネルとして受信し、デカプセル化に成功したパケット数（トンネル側の行） |
| `reassembled` | 到着時に断片化していて再組み立てに成功したパケット数 |
| `reasm-failed` | 再組み立てに失敗したパケット数（重なり・欠落・タイムアウト） |
| `mss-clamped` | TCP MSS を書き換えたパケット数 |
| `frags` 列 | このインタフェースから送出したときに生成した断片数。0 でない場合は、内側フレームがトンネル MTU を超えています（`show statistics` が note を出します） |

`decapped` が多くても断片化しているとは限りません（正常なトンネル受信でも
増えます）。断片化の有無は `reassembled` と `frags` で判断してください。

EtherIP over IPv6 のオーバーヘッドは 42 byte なので、アンダーレイ MTU 1500 なら
内側フレームは 1458 byte、内側 IPv6 の MTU は 1444、UDP ペイロードは 1396 byte
までが断片化しません（TCP は MSS クランプで自動的に収まります）。これを超える
UDP / QUIC は 2 断片になり、アンダーレイのパケット数が倍増します。
なお VLAN 子インタフェース経由で送信したパケットは子の `TX-pkts` に計上され、
親 Ethernet の `TX-pkts` は 0 のままです（物理ポートの実送信数は
`show status` の `tx` で確認できます）。

`tx-full` は「エンジンは送信しようとしたが、NIC の送信リングが埋まっていて
ドロップした」ことを意味します。`show status` の `oerrors` とは別で、こちらは
アプリケーション側で捨てた分です。`tx-full` が伸びる場合は、出力側の回線が
細い・ワーカーが追いついていない・断片化でパケット数が増えている、のいずれか
です。

`no-tunnel` が増える場合はアンダーレイに無関係なトラフィック（NDP/MLD/
他のホスト宛）が届いています。`mtu` / `df` / `frag` が増える場合はトンネルや
`tcp-mss` の設定とアンダーレイ MTU の整合を確認してください。

### 8.3 負荷時の遅延（バッファブロート）の切り分け

この実装はシェーピング / AQM を持たず、データプレーンでパケットを溜めません。
滞留しうるのは RX リング（512 記述子）、TX リング（512 記述子）、TX バッチ
（最大 32 パケット、RX バーストごとに flush）、近隣未解決キュー（宛先あたり 8
パケット、ARP/NDP は 1 秒間隔で制限）だけです。1 Gbps・1500 byte ならリング
1 本あたり約 6 ms、バッチは 1 ms 未満なので、**定常的に 100 ms を超える遅延は
このルーターの中では作れません**。回線が飽和しているときの遅延上昇は、上流
（ISP のシェーパ / OLT / CPE）のキューの可能性が高いです。

切り分けは、ダウンロード中に次を確認します。

```sh
# 1. ルーターが捨てているか（アプリ側 / ドライバ側）
router> show statistics        # drops の内訳に tx-full / neigh / mtu / frag が出るか
router> show status            # ポートの imissed / ierrors / oerrors、
                               # ワーカーの off-cpu（下記）

# 2. 遅延がルーターの WAN 側か LAN 側か
router> ping <speedtest のサーバ IP>   # 回線飽和中の RTT（データプレーン経由）
```

| 観測 | 意味 | 対処 |
| --- | --- | --- |
| `tx-full` が増える | 出力リングが飽和（回線が細い or ワーカー不足） | `--workers` と RSS キューを増やす、断片化を止める |
| `imissed` が増える | ワーカーが RX に追いついていない | ワーカー数 / キュー数、`tcpdump` の停止 |
| `frag` が増える | トンネルの MTU 不整合で断片化している | `mtu` / `tcp-mss auto` を合わせる |
| `neigh` が増える | 近隣未解決でキューあふれ | MAC/NDP の安定性を確認 |
| どれも増えない | ルーターは捨てていない | 上流（ISP/CPE）のキュー。このルーターでは制御できない |
| `worker N: off-cpu max` が ms 級 / `stalls >=1ms` が増える | ワーカー lcore が実行されていない（CPU 共有・過剰コミット・VM の vCPU 競合） | 下記「lcore の隔離」 |
| ルーターからの ping が速い | キューは LAN 側（ルーターの下流） | LAN 側の機器 / ホストを確認 |
| 最初の数発だけ遅く、その後 `rtt min/avg/max` が安定 | 直前のバルク転送の残留キュー、または経路収束 | 同じ ping を連続で 2 回実行して 2 回目が安定していれば残留キュー |

起動オプションで RSS を明示的に無効化できます（virtio-net など、ホスト側が
フロー分散を行う環境向け）。

```sh
... -- --workers 4 --no-rss
# 起動ログ: port 0: RSS disabled by --no-rss; using 4 queues and relying on
#           device/host flow steering
```

`show status` はポートごとに PMD ドライバ名と実際に作られたキュー数、ワーカーごとに
「仕事があるのに実行されていなかった時間（off-cpu）」を表示します。`queues 1` は
PMD が 1 キューペアしか提供していない（または RSS もホスト側のステアリングも無い）
状態で、その場合はワーカー 1 つで全トラフィックを処理します。リングは 512 記述子しかない
ため、**ドロップなしで数十 ms の遅延を作れるのはワーカーが動いていない場合だけ**
です（例: 800 Mbps で 4 ms 止まると約 400 KB = 300 パケットがリングに溜まる）。

```text
port 0 if0 (net_ice): rx 1822295 tx 5469783 imissed 0 ierrors 0 oerrors 0 queues 3 (2 active)
worker 0: rx 4123456 pkts, peak 61000 pps, off-cpu max 49 us (stalls >=1ms 0, windows 412), rx-idle max 12 us at 41000 pps (gaps >=10ms 1)
note: 1 RX/TX queue(s) per port, so only 1 of 4 workers receive traffic (RSS unavailable?)
```

- `queues N (M active)` … 設定したキューペア数と、実際にパケットを受けたキューの数。
  分散はフロー単位なので、フローが少ないと `queues 4 (2 active)` のように偏ります。
  キューペア数は `min(--workers, PMD が提供するペア数, mbuf プール上限)` で、
  **ワーカー 1 つにつき 1 本**です（ホスト側で `queues=12` にしても `--workers 4`
  なら 4 本）。差がある場合は `show status` が理由を注記します:

  ```text
  note: device offers 12 queue pairs, 4 used (one per worker; raise --workers to use more)
  note: mbuf pool of 8192 allows 4 of 7 queue pairs; raise TR_POOL_SIZE to use more
  ```

  RX リングは 1 本あたり 512 記述子を mbuf プールから消費するため、キューを増やす
  ときは `core/src/main.c` の `TR_POOL_SIZE`（既定 8192）も増やしてください
  （2 ポート × 12 キュー × 512 = 12288 個、半分余裕を見て 24576 以上）。
- `rx N pkts` / `peak N pps` … そのワーカー（＝そのキュー）が受信した合計と、
  1 秒窓での最大レート。マルチキュー時にフローがどのキューへ振り分けられているか
  （偏り）と、そもそも負荷が乗っていたかが分かります。`rx-idle n/a` は
  「毎秒 5000 pps 未満だった」という意味で、故障ではありません。
- `off-cpu max` / `stalls >=1ms` … 1 秒ごとの窓で「スレッドが CPU 上に無かった
  時間」から「意図的な idle sleep」を差し引いた値。データプレーンの処理ではなく
  **lcore のスケジューリング**の問題を示します。`windows` は測定した窓の数で、
  `n/a` はまだ 1 秒経過していない（起動直後）という意味です。負荷が無いときは
  0 µs になります（sleep 分は差し引かれるため）。
- `rx-idle max … at N pps` … 1 秒の窓で 5 kpps 以上流れていたときに観測した
  「パケットが 1 つも届かなかった最長時間」と、そのときのレート。
  `(gaps >=10ms M)` は 10 ms 以上の空白が発生した窓の数です。
  **`off-cpu` との比較で原因の層が分かれます。**

| `off-cpu` | `rx-idle` | 意味 | 対処 |
| --- | --- | --- | --- |
| ms 級 | `off-cpu` と同程度 | ゲストのワーカー lcore が止められている | CPU 隔離・vCPU 確保・SMT 分離 |
| µs 級 | ms 級 | パケットがゲストのリングに届いていない（vhost/ホスト側、または上流のキュー） | ホストの vhost スレッド配置と steal、上流・対向を確認 |
| µs 級 | µs 級 | ゲストのデータプレーンは健全 | 上流 / トンネル対向 / ホスト側 |

`note:` は RSS が使えずキュー数がワーカー数より少ない場合に出ます（`net_virtio` は
RSS を広告せず、ホスト側のキュー分散も無い場合は 1 キューになり、
**`--workers N` のうち 1 つだけが受信**します）。
また `net_virtio` は `imissed` / `oerrors` を実装していないため、これらが 0 でも
「ドロップが無い」証明にはなりません。エンジン側の `tx-full` / `drops` と、
上の 2 つの計器で判断してください。

- カーネル: `isolcpus=` / `nohz_full=` / `rcu_nocbs=` でワーカー用コアを隔離し、
  `taskset` か `--lcores` でそのコアに固定する
- OS の仕事（SSH、cron、監視、パッケージ更新）を隔離コアに載せない
- VM の場合: ワーカー数以上の vCPU を確保し、vCPU の steal（`%st` / `mpstat`）を監視する
- SMT を共有するコアに別の負荷を置かない

`tcpdump start` 中は全パケットをコピーするため、速度測定の間は停止してください
（`tcpdump status` で確認できます）。

## 9. テスト

```sh
make test
```

- `test_config`: 全コマンドのパース、検証、直列化ラウンドトリップ、削除。
- `test_fib`: connected / static / 再帰 next-hop / IPv6 LPM。
- `test_reasm`: IPv4/IPv6 フラグメントの逆順再組み立て、重なり拒否。
- `test_engine`: ARP、NDP、IPv4 転送、VLAN、ブリッジ、RA/SLAAC、
  データプレーン ping、MAC テーブル表示、9000 byte オーバーレイを 1500 byte
  アンダーレイへ分割して再組み立て、TCP MSS clamping とチェックサム。
  checksum 演算は参照実装との一致（長さ・チャンク分割をランダム化）と、
  TTL 減算時の差分更新が全 TTL で有効な checksum になることを検証します。
- `test_capture`: pcap ヘッダ、count 自動停止、ARP フィルタ、pcap レコード。
- Rust: EtherIP4/6 ラウンドトリップ、C ABI のレイアウトと FFI 呼び出し。
- `scripts/smoke-test.sh`: `net_null` で実プロセスを起動し、`routerctl` の
  read / configuration モード、candidate の commit / save / discard、
  未 commit / 未 save exit の拒否、`--file` トランザクション、pcap キャプチャ、
  ping、show neighbors の MAC テーブル、永続化、再起動、ホット追加、
  Rust プラグインのロードを確認。

### Debian パッケージ

ビルド済みバイナリを `.deb` にまとめられます。

```sh
make
VERSION=1.2.3 ./scripts/build-deb.sh
```

または:

```sh
make deb VERSION=1.2.3
```

生成物:

```text
dist/dpdk-tunnel-router_1.2.3-1_amd64.deb
```

インストール:

```sh
sudo apt install ./dist/dpdk-tunnel-router_1.2.3-1_amd64.deb
```

インストール先:

```text
/usr/sbin/dpdk-tunnel-router
/usr/bin/routerctl
/usr/lib/dpdk-tunnel-router/libtunnel_driver.so
/etc/dpdk-tunnel-router/main.conf
/usr/share/doc/dpdk-tunnel-router/
```

パッケージは Ubuntu 24.04 の DPDK 23.11 ランタイム
(`librte-meta-all`) を前提にビルドします。GitHub Actions の配布物は
Ubuntu 24.04 / DPDK 23.11 で生成され、`-march=x86-64-v2` でビルドされます。
ローカルで `make deb` した場合は、そのホストの DPDK にリンクされます。
`--plugin` で Rust プラグインを読み込む場合は次を指定してください。

```sh
--plugin /usr/lib/dpdk-tunnel-router/libtunnel_driver.so
```

#### GitHub Actions で Release

`v1.2.3` 形式のタグを push すると、Ubuntu 24.04 上でビルド・テスト・
`.deb` 作成を行い、GitHub Release に添付します。

```sh
git tag v1.2.3
git push origin v1.2.3
```

ワークフロー: [.github/workflows/release.yml](.github/workflows/release.yml)

- `make test` 成功時のみ Release を作成
- `.deb` と `SHA256SUMS` を添付
- `workflow_dispatch` でも手動ビルド可能（Release はタグ時のみ）

### VM で全テストを実行

ホストでビルドしたテストバイナリとランタイムライブラリを initramfs に詰め、
QEMU の VM 内で全テストを実行できます。

```sh
make vm-test
```

- QEMU / cpio / gzip が必要です。
- `/boot/vmlinuz-$(uname -r)` が読めない場合は、同じバージョンの
  `linux-image` パッケージを `apt-get download` してワークスペース内で
  展開します。
- KVM が使えない環境では TCG で起動します。
- QEMU コンソールログは `vmtest/console.log` に残ります。
- VM 内で `test_capture` / `test_config` / `test_engine` / `test_fib` /
  `test_plugin` / `test_reasm`、Rust の 9 テスト、`smoke-test.sh` を
  順に実行し、`VM_TESTS_PASS` を確認します。

## 10. 制限事項

- STP/RSTP はありません。ブリッジにループを作らないでください。
- トンネルは 1 インタフェース 1 ピアです。複数ピアはインタフェースを分けます。
- EtherIP 自体に暗号化・認証はありません。必要なら外側で IPsec を使ってください。
- 外側 IPv6 の拡張ヘッダーは未対応です（Fragment Header のみ処理）。
- ルーター自身は RA / DHCP を配布しません。
- タグ付きフレームを L3 終端する場合は `vlan-id` で VLAN 子インタフェースを
  定義してください。VLAN 子を持たない Ethernet に L3 アドレスを付けて
  タグ付きフレームを受けた場合、応答はタグなしになります。
- `--plugin` で追加したドライバー名を設定に保存した場合、次回起動時も同じ
  `--plugin` を指定してください。プラグインがないと設定検証で起動に失敗します。
- フラグメント再組み立ては 16384 byte までです。
- ローカル生成の ICMP エラー / Echo Reply は入力インタフェースの L2 で
  返します（同じリンク上の送信元を想定）。
- DPDK の NIC 設定（キュー、RSS、MTU 上限）は起動時に決まります。MTU は
  ソフトウェアで強制され、NIC は最大 9600 byte を受信できる設定にします。
- RSS 非対応の virtio-net などでは RX キューが 1 本になるため、`--workers`
  を増やしても受信は並列化されません。RSS 対応 PMD が必要です。
- pcap キャプチャはデバッグ用途です。フィルタは簡易 AND のみ（`or` 非対応）、
  IPv6 拡張ヘッダー内の L4 ポートは解釈しません。高負荷時は `drops` が
  増えることがあります。

## 11. ディレクトリ

```
core/                 C + DPDK データプレーン
  src/config*.c       コマンドパーサ、検証、永続化、表示
  src/engine.c        パケット処理（L2/L3/ARP/NDP/トンネル）
  src/tunnel.c        C トンネルドライバー + プラグインローダ
  src/capture.c       tcpdump 風 pcap キャプチャ
  src/help.c          コンテキストヘルプ
  src/reasm.c         外側フラグメント / 再組み立て
  src/fib.c           IPv4/IPv6 LPM
  tests/
rust/
  tunnel-driver/      Rust トンネルドライバーライブラリ + C ABI
  routerctl/          CLI
config/example.conf
docs/
scripts/
```
