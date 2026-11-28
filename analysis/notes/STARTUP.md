# MarketAgent.exe startup — reverse-engineering notes

Scope: packed `MarketAgent.exe` (Blade & Soul Market Agent 0.0.210.380), unpacked image
base `0x7ff7c8f80000`. All RVAs below are relative to that base; "original line" means the
line number embedded in the decompiled log call (hex constants converted to decimal).
Sources: `analysis/decomp/*.c`, the two on-disk XML files, and the first 90 lines of
`D:\log\MarketReaderAgent\marketA(20261128-111321,26748)20261128-11.log`.

---

## 1. Daemon identity, version and CLI arguments

### Identity strings (vtable of the MarketAgent daemon object, RVA `0x68b40`)

| VTable slot | Getter RVA | Returned literal | RVA of literal | Meaning |
|---|---|---|---|---|
| `+0x08` | `0x5190` | `BnS MarketA` | `0x60c70` | service name (Windows service / SCM name postfix base) |
| `+0x10` | `0x5170` | `marketA` | `0x60c48` | log tag — the `[marketA]` prefix in `Daemon.cpp` records and the file-name prefix |
| `+0x18` | `0x5180` | `MarketAgent` | `0x60c58` | name (used for transaction-log file name and `Daemon.cpp` records) |
| `+0x20` | `0x51a0` | `Blade&Soul Market Agent` | `0x60c88` | description |
| `+0x28` | `0x51b0` | `1000` (`0x3e8`) | – | timer resolution / interval (ms) |
| `+0x30` | `0x51c0` | `20` (`0x14`) | – | timer maximum (s) |
| `+0x38` | `0x5540` | prints 10 packet-version banners | `0x67958`…`0x67b58` | worker-thread-count override (returns 0; also emits the version banners) |

Version: `Daemon::readVersion()` (RVA `0x45730`, original `Daemon.cpp:0x27e` = 638) reads
`VS_FIXEDFILEINFO` from the executable with `GetFileVersionInfoW`/`VerQueryValueW` and formats
`%d.%d.%d.%d`; the resource value at run time is **0.0.210.380**. Fallback literal, used if the
resource is missing, is `0.0.210.353` (RVA `0x82ee0`). The XML config root element is
`<config module='marketA'>`, matching the log tag.

Window-title strings chosen in `onStart` (RVA `0x67c0`, original `MarketAgent.cpp:0x236`–`0x244`;
decomp lines 877–886):

* service-mode 0 → `Blade&Soul Market Agent %s`
* service-mode 1 → `Blade&Soul Market Dealer Agent %s`
* service-mode 2 → `Blade&Soul Market Reader Agent %s`

(`%s` = version, e.g. `... 0.0.210.380`.)

### CLI (`main`, RVA `0x442f0` / `Memory.cpp`, decompiled `Memory.cpp.c:64-152`)

Options are compared case-insensitively with `_wcsicmp`:

* `--version` (checked first, any position) — prints two lines and calls `exit(0)`:

  ```
  Blade&Soul Market Agent
  MarketAgent service 0.0.210.359 / PlatformBinary server 0.0.210.380
  ```

  The `0.0.210.359` is the required `XmlReader_sv64.dll` interface version literal
  (`0x82f78`); the last field is the executable's version from the resource.
  (RVA `0x44532`–`0x44595`; source `Memory.cpp` main loop, `Daemon.cpp` vtable +0x18/+0x20.)
* `--help` — prints the usage block (`FUN_7ff7c8fc4090`, RVA `0x4090`, decompiled at
  `Crypto.cpp.c:2524-2553`) and exits with code 1. Text:

  ```
  Usage: %s [<option>]
        --help          : this screen.
        --version       : version.
        --window        : window console mode. DEFAULT
        --window-exitcmd: window console mode and exit cmd
        --text          : text console mode.
        --install [<postfix>] [<confdir>] : install service [...]
        --uninstall [<postfix>]           : uninstall service [...]
  ```
* `--text` → run mode 1 (text console); `--window` → run mode 2 (window console).
* `--install [postfix] [confdir]` → `FUN_7ff7c8fd0eb0` (service install), `exit(0)`.
* `--uninstall [postfix]` → `FUN_7ff7c8fd1130`, `exit(0)`.
* `--conf <dir-or-file>` → copies the substring starting at `argv[i] + 2 + 6*2` bytes
  (i.e. past `"--conf "`, `DAT_7ff7c90154b8 = 6 = wcslen(L"--conf")`) into
  `Daemon::configPath_` at object offset `+0x5e` (`FUN_7ff7c8fc61d0`, RVA `0x61d0`).
  An unrecognised option triggers `--help` and exit 1.
* Default run mode: `GetConsoleWindow()==0` → 0 (Windows service); non-zero → 2 (window).
  Start is `FUN_7ff7c8fc4900` (RVA `0x44900`, `Daemon.cpp:0x143`–`0x148`), which opens the
  console (service / window / text), then calls `Daemon::start()` (RVA `0x44cf0`).

---

## 2. `initLog`, config definition table and `PrintAll`

### `initLog` — `FUN_7ff7c8f858d0` (RVA `0x58d0`, original `MarketAgent.cpp:0x105`–`0x11b`,
decompiled `MarketAgent.cpp.c:273-333`)

1. `GetLogTag()` → `L"marketA"`.
2. `FUN_7ff7c8fcb2a0` (RVA `0x4b2a0`, `DaemonConfig.cpp`) loads the XML config and returns a
   config packet, stored at daemon `+0x728`. File selection (`0x4b2c9`–`0x4b312`):
   `PathIsFileSpecW(L"marketagent.config.xml")` and a non-empty `Daemon::configPath_` ⇒
   `swprintf(L"%s\\%s", configPath, L"marketagent.config.xml")`; otherwise the bare
   `marketagent.config.xml` is used relative to the CWD/exe directory.
3. The loader `LoadLibraryW(L"XmlReader_sv64.dll")`, resolves
   `GetInterfaceVersion`, `CreateXmlReader`, `DestroyXmlReader`, `CreateXmlConfigReader`,
   `DestroyXmlConfigReader`, `EncodeToConfigPacket`, `DecodeFromConfigPacket`; the interface
   version must be exactly `L"13"`, otherwise a console error is printed and the process
   sleeps 5000 ms (`0x4b3a5`–`0x4b3e9`). `CreateXmlConfigReader` is initialised with
   **37 definition entries** (`0x25`) and a **136-byte (0x88) packed config buffer**, using
   the error callback at RVA `0x4b670` (`DaemonConfig.cpp:0x6e`). Failures print
   `[config], ...` messages and sleep 5000 ms; the packet is decoded on success.
4. `service-mode` is read from the packet at `+0x80`. Valid values `0`, `1`, `2` only.
   The daemon capability masks are written: `+0x218 = 7`; `+0x21c = 0x105` for modes 0/1,
   `0x147` for mode 2 (`0x5915`–`0x595b`).
5. `FUN_7ff7c8fc2230` (RVA `0x42230`) is called with packet field `+8` (`log-path`) to
   initialise the log-file naming (patterns `%s\%s.%04d%02d%02d-%02d.%s`,
   `%s\%s.%04d%02d%02d-%02d%02d%02d.%s`, `%s\%s.%04d%02d%02d-%02d%02d%02d.%s`;
   RVAs `0x608c0`, `0x60908`, `0x60940`). This produces
   `marketA(20261128-111321,26748)20261128-11.log`.
6. A `0x508`-byte object is allocated from memory-manager section 1 and initialised with
   `FUN_7ff7c8fc8670(obj, logPath)` (`0x596c`–`0x59cc`).
7. Finally `FUN_7ff7c8f840b0` (RVA `0x40b0`, `TransactionJob.cpp:0x17f`–`0x1b2`) is called with
   `GetName()` = `MarketAgent` and `transaction-log-path`. It creates
   `MarketAgent(%04d%02d%02d-%02d%02d%02d,%05d)` (date/time + PID, e.g.
   `MarketAgent(20261128-111321,26748)`) under `D:\log\MarketReaderAgent\transaction\`
   and emits the first startup line: `[tranjob],setup transaction log`
   (source `..\Shared\TransactionJob.cpp:434`, level 3 = notice, tag `[tranjob]`).

### Config definition table (37 entries, runtime array base `0x7ff7c90154d0`,
RVA `0x954d0`, stride `0x28`)

`XmlConfigDef` ABI: `offset @+0` (qword, `-1` = group header), `name @+8` (wchar*),
`type @+0x10` (dword), `flags @+0x14` (dword), `description @+0x20` (wchar*).
Group rows have `name = NULL`, `type = 0`, `flags = 0`, `offset = -1`; their description is
the printed group title. Order is exactly the `PrintAll` order:

| # | Group (description) | Option name | Type | Offset | Flags | Description / printed value in the log |
|---|---|---|---|---|---|---|
| 0 | `path` | *(group)* | – | -1 | 0 | `==== path ====` |
| 1 | | `root-path` | 7 | 0 | 1 | `full root path` → `D:\Service\MarketReaderAgent\` |
| 2 | | `log-path` | 7 | 8 | 1 | `full log path` → `D:\log\MarketReaderAgent\` |
| 3 | | `config-path` | 7 | 16 | 1 | `full config path` → `D:\Service\MarketReaderAgent\config\` |
| 4 | | `transaction-log-path` | 7 | 24 | 1 | `fully qualified transaction log directory` → `D:\log\MarketReaderAgent\transaction\` |
| 5 | `system configuration` | *(group)* | – | -1 | 0 | `==== system configuration ====` |
| 6 | | `worker-thread` | 1 | 32 | 0 | `0 is system recommend` → 0 |
| 7 | | `max-world-session-count` | 1 | 36 | 0 | `0 is default` → 1000 |
| 8 | | `max-proxy-session-count` | 1 | 40 | 0 | `0 is default` → 0 |
| 9 | | `transaction-timeout` | 1 | 44 | 0 | `transaction timeout(msec). 0 means no timeout on transactoin` → 30000 |
| 10 | | `transaction-hash-count` | 1 | 48 | 0 | `transaction hash count. 1 : default` → 64 |
| 11 | | `dump-type` | 1 | **128** | 0 | `0: no dump, 1: minimal dump(default), 2: full dump` → 2 |
| 12 | | `service-mode` | 1 | 72 | 1 | `1: only dealer, 2: only reader` → 2 |
| 13 | `marketagent network configuration` | *(group)* | – | -1 | 0 | |
| 14 | | `internal-port` | 1 | 52 | 1 | `internal port` → 20701 |
| 15 | | `manage-port` | 1 | 56 | 1 | `manage port` → 30700 |
| 16 | | `world-port` | 1 | 60 | 1 | `service port` → 20700 |
| 17 | | `proxy-enable` | 4 | 64 | 1 | `proxy session enable` → `no` |
| 18 | | `proxy-port` | 1 | 68 | 1 | `proxy search service port` → 20700 |
| 19 | `postoffice network configuration` | *(group)* | – | -1 | 0 | |
| 20 | | `postoffice-wid` | 1 | 76 | 1 | `postoffice world id` → 10010 |
| 21 | | `postoffice-address` | 5 | 80 | 1 | `postoffice address` → `127.0.0.1` |
| 22 | | `postoffice-port` | 1 | 84 | 0 | `postoffice port` → 20500 |
| 23 | `cachegate network configuration` | *(group)* | – | -1 | 0 | |
| 24 | | `cachegate-wid` | 1 | 88 | 1 | `cachegate world id` → 10060 |
| 25 | | `cachegate-address` | 5 | 92 | 1 | `cachegate address` → `127.0.0.1` |
| 26 | | `cachegate-port` | 1 | 96 | 0 | `cachegate port` → 20800 |
| 27 | `marketdealer network configuration` | *(group)* | – | -1 | 0 | |
| 28 | | `marketdealer-wid` | 1 | 100 | 1 | `marketdealer world id` → 10030 |
| 29 | | `marketdealer-address` | 5 | 104 | 1 | `marketdealer address` → `127.0.0.1` |
| 30 | | `marketdealer-port` | 1 | 108 | 0 | `marketdealer port` → 20300 |
| 31 | `marketreader network configuration` | *(group)* | – | -1 | 0 | |
| 32 | | `marketreader-wid` | 1 | 112 | 1 | `marketreader world id` → 10040 |
| 33 | | `marketreader-address` | 5 | 116 | 1 | `marketreader address` → `127.0.0.1` |
| 34 | | `marketreader-port` | 1 | 120 | 0 | `marketreader port` → 20400 |
| 35 | `agent configuration` | *(group)* | – | -1 | 0 | |
| 36 | | `agent-id` | 1 | 124 | 1 | `marketagent predefined agent id` → 11031 |

Type codes used by `PrintAll` (jump table at RVA `0x4b8f4`, `FUN_7ff7c8fcb690` RVA `0x4b690`,
original `DaemonConfig.cpp:0x84`–`0xa4`):

* 1 → `%d` (32-bit int), line **141** (`0x8d`)
* 2 → `%I64d`, line 142; 3 → `%f`, line 143
* 4 → boolean, prints `yes`/`no`, line **144** (`0x90`)
* 5 → IPv4 address converted with the `inet_ntoa`-like call at RVA `0x4a160`, line **148** (`0x94`); null → `N/A`
* 6/7 → wide string, line **156** (`0x9c`); null/empty → `N/A`
* 8 → narrow string converted with `MultiByteToWideChar`, line **164** (`0xa4`)
* group header → `[%s], ==== %s ====`, line **132** (`0x84`)

Every value line is prefixed `[marketagent config]` (`rsi = L"marketagent config"` at
`0x4b6c6`).

---

## 3. `initialize()` — pools, job-id, transaction log, world list

`FUN_7ff7c8f85a10` (RVA `0x5a10`, original `MarketAgent.cpp:0x12b`–`0x1ab`, decompiled
`MarketAgent.cpp.c:337-498`):

1. If the daemon config's service-mode (`config +0x48`) is 0 → log error
   `[agent], initialize service mode fail, servicemode:%d` (`MarketAgent.cpp:311`, `0x137`) and fail.
2. **Job-id generator**: if `DAT_7ff7c90154a0 == 0`, seed is drawn at `0x7ff7c8f83290`,
   stored in `DAT_7ff7c90154a8`, and logged as
   `[agent], initial job-id seed value: 0x%016I64X` (`MarketAgent.cpp:323`, `0x143`) —
    run value `0x01DD7F2118BC77C9`. A `0x50`-byte time-based ID generator (vtable
   `0x7ff7c8fe8d10`) is allocated from memory-manager section 0 (`MarketAgent.cpp:328`,
   `0x148`); fields `[6]=DAT_7ff7c901634c` (transaction timeout), `[7]=0x10`, `[8]=[9]=0`;
   stored in `DAT_7ff7c90166c0`. Failure path: `[agent], initialize job-id generator fail`
   (`MarketAgent.cpp:320`, `0x140`). Generating IDs is `FUN_7ff7c8f852e0` (RVA `0x52e0`,
   `MarketAgent.cpp:0x49`), which crashes the process if the generator is missing.
3. **Transaction manager / pool timer**: `0x68`-byte object from memory-manager section 1,
   vtable `0x7ff7c8fdeb90`, set up as a timer with `*(int*)+0xc = 1`, `+1 = 10`, `-1` ids,
   stored at `DAT_7ff7c8f90166c8` (`MarketAgent.cpp:329`, `0x149`; decomp lines 389–411).
   The actual transaction log file was already opened in `initLog` (section 2).
4. **14 object pools** — each pair is `FUN_7ff7c8f81970(pool)` (RVA `0x1970`, source
   `..\Shared\ObjectPool.cpp:0x97`–`0xa7`) then `FUN_7ff7c8f81f20(pool)` (RVA `0x1f20`,
   source `0x18a` = 394). `ObjectPool::init` allocates **1000** free objects up front and
   sets a hard cap of **10000** (`*(int*)+0x28 = 10000`, `+0x18` = object size). Each pool is
   added to the shared pool-timer queue with a monotonically increasing id (`10`…`23`).
   Order (from `MarketAgent.cpp.c:412-439` and the startup log):

   | Pool global | Obj size | Initial capacity / max | Timer id | Object class (from vtable / destructor xrefs) |
   |---|---:|---:|---:|---|
   | `0x7ff7c9016fe0` | 304 | 1000 / 10000 | 10 | LogFile (vft `0x7ff7c8fff4e0`) |
   | `0x7ff7c9016b10` | 120 | 1000 / 10000 | 11 | CancelPurchaseReservationJob (vft `0x7ff7c8fecdd8`) |
   | `0x7ff7c9016dd0` | 152 | 1000 / 10000 | 12 | Network / session object (vft `0x7ff7c8ffed70`) |
   | `0x7ff7c9017140` | 128 | 1000 / 10000 | 13 | PacketBuffer (vft `0x7ff7c8fffaf0`) |
   | `0x7ff7c9016900` | 120 | 1000 / 10000 | 14 | AbandonBidJob (vft `0x7ff7c8fea590`) |
   | `0x7ff7c9016e80` | 296 | 1000 / 10000 | 15 | Db object (vft `0x7ff7c8fff060`) |
   | `0x7ff7c90169b0` | 128 | 1000 / 10000 | 16 | CacheGatePacketHandler / packet object |
   | `0x7ff7c9016c70` | 144 | 1000 / 10000 | 17 | CrashHandler object (vft `0x7ff7c8ffe5c0`) |
   | `0x7ff7c9017090` | 144 | 1000 / 10000 | 18 | DelayedRelease (vft `0x7ff7c8fff7e8`) |
   | `0x7ff7c9016850` | 128 | 1000 / 10000 | 19 | MarketAgent base job (vft `0x7ff7c8fea1e0`) |
   | `0x7ff7c9016f30` | 296 | 1000 / 10000 | 20 | UpdatePerfCounter (vft `0x7ff7c8fff420`) |
   | `0x7ff7c9016a60` | 128 | 1000 / 10000 | 21 | CancelBidReservationJob (vft `0x7ff7c8fecd30`) |
   | `0x7ff7c9016d20` | 144 | 1000 / 10000 | 22 | CrashHandler object (vft `0x7ff7c8ffe958`) |
   | `0x7ff7c9016bc0` | 2448 | 1000 / 10000 | 23 | CancelSaleReservationJob-type large object (vft `0x7ff7c8fee630`) |

5. A `0x50`-byte object from section 0 (`MarketAgent.cpp:349`, `0x15d`) is turned into the
   transaction/job manager by `FUN_7ff7c8f83a60` and stored at agent `+0x820`.
6. Proxy auth manager (`0x20` bytes, `MarketAgent.cpp:351`, `0x15f`) and proxy transaction
   manager (`0x28` bytes, `MarketAgent.cpp:352`, `0x160`) are allocated and initialised by
   `FUN_7ff7c8fad140` / `FUN_7ff7c8fada90`; on success agent `+0x732` (proxy flag) = 1.
   Failure strings: `[agent], failed to initialize proxy auth manager`
   (`MarketAgent.cpp:355`) and `[agent], failed to initialize proxy transaction manager`
   (`MarketAgent.cpp:360`).

### World-list loading (in `initNetwork`, but logically config loading)

`FUN_7ff7c8f85e70` (RVA `0x5e70`, original `MarketAgent.cpp:0x17a`–`0x22b`, decompiled
`MarketAgent.cpp.c:502-856`) builds the world manager first:

* `0x70`-byte world-session manager, vtable `0x7ff7c8fe8bc0`; handler lists
  `DAT_7ff7c9014520` (cmd-offset 0) and `DAT_7ff7c9014720` (cmd-offset 1). It logs
  `[worldmgr], world session manager initialized, packet-handler-list:%p, cmd-offset:%d`
  (`Source\WorldChannel.cpp:2139`, `0x85b`, level 1/debug).
* World config file path = `<config-path option> + "\" + "gamed-list.config.xml"`
  (literal `gamed-list.config.xml` at RVA `0x60c18`; path buffer `0x104` wchars;
  `MarketAgent.cpp:416` = `0x1a0`). The file used is
  `D:\Service\MarketReaderAgent\config\gamed-list.config.xml`, which contains:

  ```xml
  <?xml version='1.0' encoding='UTF-8'?>
  <gamed-list>
      <!-- <gamed wid='[world-id]' ip-address='[internal-IP]' internal-port='[internal-port]'/> -->
      <gamed wid='7801' ip-address='172.17.86.194' internal-port='20100' />
  </gamed-list>
  ```

* `FUN_7ff7c8fbe260` (RVA `0x3e260`, `WorldChannel.cpp:0x86d`–`0x8d2`) loads
  `XmlReader_sv64.dll`, checks interface version against `DAT_7ff7c8fe7b8c`, iterates
  `<gamed>` elements and reads exactly the attributes `wid`, `ip-address`, `internal-port`.
  Each produces a `0xc`-byte record `{short wid; uint32 ip; short port}`; unknown elements /
  bad attribute values are logged at lines 2237/2224. The records are registered by
  `FUN_7ff7c8fbe8d0` (RVA `0x3e8d0`, `WorldChannel.cpp:0x8ec`–`0x90f`): a `0x38`-byte world
  channel is created with `wid @+0x28`, IPv4 `in_addr @+0x2c`, `port @+0x30`, then
  `FUN_7ff7c8fbefb0` registers it (`WorldChannel.cpp:0x97d`=2429 `world registered`,
  `0x909`=2313 `world #%d added`, `0x90f`=2319 `setup world list complete, world-count:%d`,
  `0x8d2`=2258 `setup world list with xml complete, xml:%s`).
  Duplicate registration logs `[worldmgr], world registered; already exists`
  (`WorldChannel.cpp:0x??`, decomp line 4418); changing IP/port logs
  `world #%d's ip/port changed` (`0x8f8`=2296).

---

## 4. `initNetwork()` — ports, peers and hello packets

`service-mode` is read from config `+0x48` into `iVar3` (`MarketAgent.cpp.c:579`).

### Ports opened

| Port id | Opened by (RVA / source line) | Mode 0 (both) | Mode 1 (dealer) | Mode 2 (reader — this run) |
|---|---|---|---|---|
| 1 — world service port `20700` | `FUN_7ff7c8fc9dc0(1, world-port, worldMgr, …)` in `FUN_7ff7c8f85e70`, src `MarketAgent.cpp:496` and `:546`; success logs at lines 500 / 550 | yes | yes | **yes** (line 550) |
| 2 — cachegate channel port | `FUN_7ff7c8fc9dc0(2,0,…)` in mode-0/1 block; failure log at `MarketAgent.cpp:448`, success at `:458` | yes | yes | no |
| 3 — postoffice channel port | mode-0/1 block; failure log `MarketAgent.cpp:464`, success `:474` | yes | yes | no |
| 4 — marketdealer channel port | mode-0/1 block; failure log `MarketAgent.cpp:480`, success `:490` | yes | yes | no |
| 5 — marketreader channel port | mode-0/2 block; failure log `MarketAgent.cpp:512`, success `:522` (`init marketreader channel ok`) | yes | no | **yes** |
| 6 — proxy port `20700` | mode-0/2 block; failure log `MarketAgent.cpp:536`, success `:540` (only when `proxy-enable == 1`, config `+0x40` byte) | if proxy | if proxy | no (`proxy-enable=no` in XML) |

`internal-port` 20701 and `manage-port` 30700 are framework/network parameters (handled by
`FUN_7ff7c8fc99a0`/the daemon framework, RVA around `0x4b9a0`); neither appears as an
`initNetwork` port-open log. The reader's world port accepts inbound world sessions — the
log's second-to-last line is a new port-id 1 session (`session-id:100000001`) two minutes
after startup.

### Outbound peers

In **service-mode 2 (reader)** the only outbound connection at startup is to **marketreader**:
`wid 10040`, `127.0.0.1:20400`. Log evidence:

```
Port.cpp:648      [session] created, port-id:5, session-id:500000001
Connection.cpp:151 [session] test, reconnect, ... addr:(127.0.0.1:50506)
Session.cpp:431   [session] connect to, port id: 5, id:500000001, ... ip:127.0.0.1, port:20400
MarketReaderChannel.cpp:43 [channel] 0x0000000500000001, 10040, connect
```

In mode 1 (dealer) the code instead initialises channels to **cachegate** (`10060`,
`127.0.0.1:20800`), **postoffice** (`10010`, `127.0.0.1:20500`) and **marketdealer**
(`10030`, `127.0.0.1:20300`); mode 0 does both sets. The configured port/wid triples come
from the XML options listed in section 2.

### Hello packets sent by the agent (wire format chars from `FUN_7ff7c8fc8060` compose calls)

| Peer | Format | Fields in wire order | Log line |
|---|---|---|---|
| marketreader | `hhhh` (`FUN_7ff7c8fa0770`, RVA `0x20770`, `MarketReaderChannel.cpp:180` = `0xb4`) | `cmd=1`, `marketreader-packet-version=11` (`0xb`), `economy-common-packet-version=10` (`0xa`), `agent-wid=11031` (`agent +0x730`) | `[channel], 0x%016I64X, %I64d, send, cmd:%d, marketreader-packet-version:%d, economy-common-packet-version:%d, agent-wid:%d` |
| cachegate | `hhhh` (`FUN_7ff7c8f8add0`, RVA `0xadd0`, `CacheGateChannel.cpp:89` = `0x59`) | `cmd=1`, `cachegate-packet-version=4`, `economy-common-packet-version=10`, `agent-wid=11031` | `[channel] … send, cmd:%d` |
| marketdealer | `hhhhhQ` (`FUN_7ff7c8f93b80`, RVA `0x13b80`, `MarketDealerChannel.cpp:210` = `0xd2`) | `cmd=1`, `marketdealer-packet-version=14` (`0xe`), `marketagent-packet-version=8`, `economy-common-packet-version=10`, `agent-wid=11031`, `connectionType=1` (int64) | `[channel] … send, cmd:%d, marketdealer-packet-version:%d, marketagent-packet-version:%d, economy-common-packet-version:%d, agent-wid:%d, connectionType:%d` |
| postoffice | `hhhhhQ` (`FUN_7ff7c8fab380`, RVA `0x2b380`, `PostOfficeChannel.cpp:188` = `0xbc`) | `cmd=1`, `postoffice-packet-version=<port obj +0x3c = 15/0xf>`, `postofficeagent-packet-version=<port obj +0x40>`, `economy-common-packet-version=10`, `agent-wid=11031`, `connection-type=<byte port obj +8>` (int64) | `[channel] … send, cmd:%d, postoffice-packet-version:%d, postofficeagent-packet-version:%d, economy-common-packet-version:%d, connection-type:%d` |

The packet-version banner printed by the vtable `+0x38` override (`FUN_7ff7c8f85540`, RVA
`0x5540`) gives the constants: `economycommon 10`, `postoffice 15`, `marketdealer 14`,
`marketreader 11`, `marketagent 8`, `marketservice 20`, `cachegate 4`, `cacheeconomy 15`,
`marketsearchservice 8`, `proxyservice 1`.

Hello acknowledgements are handled asynchronously: the reply is `"h"` with value `2`
(success) or `"hh"` with `cmd=3` and reason `5,6,7,8,9`. In the log:

```
ThreadFreePacketPump.cpp:187 [packet-pump] post, 1
ThreadFreePacketPump.cpp:87  [packet-pump] handle start, 1, session:0x0000000500000001, command:2
MarketReaderPacketHandler.cpp:33 [channel] 0x0000000500000001, 10040, hello ok
ThreadFreePacketPump.cpp:93  [packet-pump] handle end, 1, session:0x0000000500000001, command:2
```

`hello ok` is `FUN_7ff7c8fa0d80` (RVA `0x20d80`, `MarketReaderPacketHandler.cpp:33` = `0x21`).

### Inbound world-port hello validation (`MarketServicePacketHandler.cpp`)

`FUN_7ff7c8fa36a0` (RVA `0x236a0`, source `0x3d`–`0x86`, decompiled lines 7–161):

* Wire format `"hhhhih"` (decompose `FUN_7ff7c8fc0580` at `0x23781`):
  `h cmd(1)`, `h marketServicePacketVer`, `h economyCommonPacketVer`, `h wid`,
  `i ipv4-address`, `h port`.
* Rejects an already-authed session (`[world], already authed session`, line 61/`0x3d`).
* `marketServicePacketVer` must equal **20** (`0x14`, line 73/`0x49`) — reply `"hh" (3,5)` on mismatch,
  log `[world], hello fail; market-service packet version mismatch, require:%d, ...`.
* `economyCommonPacketVer` must equal **10** (`0xa`, line 79/`0x4f`) — reply `"hh" (3,5)`.
* `wid` must resolve in the world manager (`FUN_7ff7c8fbf100`, RVA `0x3f100`) — reply
  `"hh" (3,6)`, log `[world], hello fail; not capable world` (line 86/`0x56`).
* IPv4 `i` field must equal the registered world's `in_addr` at channel `+0x2c` — reply
  `"hh" (3,8)`, log `[world], hello fail; ip mismatch, require:%s, ...` (line 94/`0x5e`).
* `h port` must equal the registered world's `port` at `+0x30` — reply `"hh" (3,9)`,
  log `[world], hello fail; port mismatch, require:%d, ...` (line 101/`0x65`).
* If a session already exists on that world channel, it is replaced; the old session is
  closed and reply `"hh" (3,7)` is sent, with
  `[world], hello fail; session already exists, old:…, new:…` (line 108/`0x6c`),
  `[world], close old session` (line 119/`0x77`).
* Success binds the session, replies `"h" 2`, and logs
  `[world], hello success, wid:%d, ip:%s, port:%d` (line 132/`0x84`).
* Other packet handlers in this file reject commands when `service-mode == 2` with
  `[world], handle fail, not allowed, service-mode:%d, cmd:%d` (e.g. lines 145, 264, …).

---

## 5. Exact startup log lines (first 90 lines of the supplied file)

Levels: 1 = `(debug)`, 3 = `(notice)`, 0 = error/fatal. All timestamps `2026/11/28-11:13:21`
unless noted.

| # | Time | Source:line | Level | Tag | Message (values from this run) |
|---:|---|---|---|---|---|
| 1 | .653 | `TransactionJob.cpp:434` | notice | `[tranjob]` | `setup transaction log` |
| 2 | .661 | `Daemon.cpp:483` | debug | `[marketA]` | `Starting, daemon: Blade&Soul Market Agent, version: 0.0.210.380, desc: Blade&Soul Market Agent` |
| 3 | .661 | `Daemon.cpp:484` | debug | `[marketA]` | `Network Configuration, daemon: Blade&Soul Market Agent, hostname: WIN-TCL813L8OKK, public: 0.0.0.0, internal: 172.17.86.194` |
| 4 | .661 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== path ====` |
| 5–8 | .661 | `DaemonConfig.cpp:156` | debug | `[marketagent config]` | `root-path : D:\Service\MarketReaderAgent\`; `log-path : D:\log\MarketReaderAgent\`; `config-path : D:\Service\MarketReaderAgent\config\`; `transaction-log-path : D:\log\MarketReaderAgent\transaction\` |
| 9 | .661 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== system configuration ====` |
| 10–16 | .661–.662 | `DaemonConfig.cpp:141` | debug | `[marketagent config]` | `worker-thread : 0`, `max-world-session-count : 1000`, `max-proxy-session-count : 0`, `transaction-timeout : 30000`, `transaction-hash-count : 64`, `dump-type : 2`, `service-mode : 2` |
| 17 | .662 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== marketagent network configuration ====` |
| 18–20 | .662 | `DaemonConfig.cpp:141` | debug | `[marketagent config]` | `internal-port : 20701`, `manage-port : 30700`, `world-port : 20700` |
| 21 | .662 | `DaemonConfig.cpp:144` | debug | `[marketagent config]` | `proxy-enable : no` |
| 22 | .662 | `DaemonConfig.cpp:141` | debug | `[marketagent config]` | `proxy-port : 20700` |
| 23 | .662 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== postoffice network configuration ====` |
| 24–26 | .662 | `DaemonConfig.cpp:141/148/141` | debug | `[marketagent config]` | `postoffice-wid : 10010`, `postoffice-address : 127.0.0.1`, `postoffice-port : 20500` |
| 27 | .662 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== cachegate network configuration ====` |
| 28–30 | .662 | `DaemonConfig.cpp:141/148/141` | debug | `[marketagent config]` | `cachegate-wid : 10060`, `cachegate-address : 127.0.0.1`, `cachegate-port : 20800` |
| 31 | .662 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== marketdealer network configuration ====` |
| 32–34 | .662 | `DaemonConfig.cpp:141/148/141` | debug | `[marketagent config]` | `marketdealer-wid : 10030`, `marketdealer-address : 127.0.0.1`, `marketdealer-port : 20300` |
| 35 | .663 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== marketreader network configuration ====` |
| 36–38 | .663 | `DaemonConfig.cpp:141/148/141` | debug | `[marketagent config]` | `marketreader-wid : 10040`, `marketreader-address : 127.0.0.1`, `marketreader-port : 20400` |
| 39 | .663 | `DaemonConfig.cpp:132` | debug | `[marketagent config]` | `==== agent configuration ====` |
| 40 | .663 | `DaemonConfig.cpp:141` | debug | `[marketagent config]` | `agent-id : 11031` |
| 41 | .663 | `MarketAgent.cpp:323` | debug | `[agent]` | `initial job-id seed value: 0x01DD7F2118BC77C9` |
| 42–55 | .663–.665 | `ObjectPool.cpp:167` + `ObjectPool.cpp:394` | debug + notice | `[objpool]` | 14 × `initialized, obj-size:<304,120,152,128,120,296,128,144,144,128,296,128,144,2448>, initial-capacity:1000` followed by `objpool added to timer, id:10` … `id:23` |
| 56 | 22.672 | `WorldChannel.cpp:2139` | debug | `[worldmgr]` | `world session manager initialized, packet-handler-list:00007FF7C9014520, cmd-offset:0` |
| 57 | 22.672 | `WorldChannel.cpp:2429` | debug | `[worldmgr]` | `world registered, wid:7801, ip:172.17.86.194, port:20100` |
| 58 | 22.672 | `WorldChannel.cpp:2313` | notice | `[worldmgr]` | `world #7801 added, ip:172.17.86.194, port:20100` |
| 59 | 22.672 | `WorldChannel.cpp:2319` | notice | `[worldmgr]` | `setup world list complete, world-count:1` |
| 60 | 22.672 | `WorldChannel.cpp:2258` | notice | `[worldmgr]` | `setup world list with xml complete, xml:D:\Service\MarketReaderAgent\config\gamed-list.config.xml` |
| 61 | 22.672 | `Port.cpp:648` | debug | `[session]` | `created, port-id:5, session-id:500000001, session:0000000005230000` |
| 62 | 22.673 | `Connection.cpp:151` | debug | `[session]` | `test, reconnect, this:0000000005230188, addr:(127.0.0.1:50506)` |
| 63 | 22.673 | `Session.cpp:431` | debug | `[session]` | `connect to, port id: 5, id:500000001, this:0000000005230000, ip:127.0.0.1, port:20400` |
| 64 | 22.673 | `MarketReaderChannel.cpp:43` | debug | `[channel]` | `0x0000000500000001, 10040, connect` |
| 65 | 22.673 | `MarketReaderChannel.cpp:180` | debug | `[channel]` | `0x0000000500000001, 10040, send, cmd:1, marketreader-packet-version:11, economy-common-packet-version:10, agent-wid:11031` |
| 66 | 22.673 | `ThreadFreePacketPump.cpp:187` | debug | `[packet-pump]` | `post, 1` |
| 67 | 22.673 | `ThreadFreePacketPump.cpp:87` | debug | `[packet-pump]` | `handle start, 1, session:0x0000000500000001, command:2` |
| 68 | 22.673 | `MarketReaderPacketHandler.cpp:33` | debug | `[channel]` | `0x0000000500000001, 10040, hello ok` |
| 69 | 22.673 | `ThreadFreePacketPump.cpp:93` | debug | `[packet-pump]` | `handle end, 1, session:0x0000000500000001, command:2` |
| 70 | 22.673 | `MarketAgent.cpp:522` | debug | `[agent]` | `init marketreader channel ok` |
| 71 | 22.674 | `MarketAgent.cpp:550` | debug | `[agent]` | `open world port ok` |
| 72 | 22.674 | `MarketAgent.cpp:555` | debug | `[agent]` | `network initialized` |
| 73 | 22.674 | `ObjectPool.cpp:373` | debug | `[objpool]` | `objpool timer start, resolution:1000` |
| 74 | 22.674 | `MarketAgent.cpp:582` | debug | `[agent]` | `ready` |
| 75 | 22.676 | `Daemon.cpp:530` | debug | `[marketA]` | `start, daemon: Blade&Soul Market Agent, version: 0.0.210.380, loading time: 1047` |
| 76 | 11/28 11:15:27.114 | `Port.cpp:648` | debug | `[session]` | `created, port-id:1, session-id:100000001, session:0000000000FF0000` |

Mapping of decompiled hex constants to the decimal source lines above:
`Daemon.cpp:0x1e3=483`, `0x1e4=484`, `0x212=530`; `MarketAgent.cpp:0x143=323`,
`0x20a=522`, `0x226=550`, `0x22b=555`, `0x246=582`; `DaemonConfig.cpp:0x84=132`,
`0x8d=141`, `0x90=144`, `0x94=148`, `0x9c=156`; `TransactionJob.cpp:0x1b2=434`;
`ObjectPool.cpp:0xa7=167`, `0x175=373`, `0x18a=394`; `WorldChannel.cpp:0x85b=2139`,
`0x8d2=2258`, `0x909=2313`, `0x90f=2319`, `0x97d=2429`;
`MarketReaderPacketHandler.cpp:0x21=33` (`hello ok`);
`MarketServicePacketHandler.cpp:0x84=132` (world `hello success`).

---

## 6. Timers, state transitions, reload / cooldown / shutdown

### Daemon framework (RVA `0x44cf0`, `Daemon.cpp:0x18f`–`0x22e`)

* Console opened, state set to **3 (STARTING)** and console notified; log
  `[%s], starting, daemon: %s, version: %s` (console only).
* `initLog()` → `initialize()` → a timer queue is created with
  `FUN_7ff7c8fcf7c0(timers, GetTimerInterval()=1000, GetTimerMaxTime()*(1000/interval)+1)`
  and a perf-counter object (`Daemon.cpp:0x1f9`/`0x1fe`, decomp lines 423–463) with
  initial values `1000` and `10000`.
* `initNetwork()` → `onStart()` → state **4 (RUNNING)**; log
  `[%s], start, daemon: %s, version: %s, loading time: %I64d` (`Daemon.cpp:530`) —
  `1047 ms` in this run, measured from `GetTickCount64()` at daemon construction.
* Main loops: `FUN_7ff7c8fc5e20` (RVA `0x5e20`, console/non-wait mode) and
  `FUN_7ff7c8fc5f70` (RVA `0x5f70`, service mode) tick every **600 ms** (`0x258`),
  pump timers and check the stop event. Service loop logs
  `[%s], no wait; wait interval is less than threshold` (`Daemon.cpp:992`, `0x3e0`) if the
  wait interval is too short.
* Shutdown side of `start()`: state 2 → log `[%s], stop...` (`Daemon.cpp:538`) and
  `[%s], stopping...`; state 1 → log `[%s], stopped...`; releases timer queue, perf
  counters, console, event and memory-manager section 0.

### Object-pool timer

* 14 pools are inserted into the shared pool-timer queue during `initialize()`
  (`ObjectPool.cpp:394`, notice, ids 10–23).
* `onStart()` calls `FUN_7ff7c8f81e70` (RVA `0x1e70`) which sets the pool timer's field
  `+0x60 = 1000` and registers it with the daemon timer queue:
  `[objpool], objpool timer start, resolution:1000` (`ObjectPool.cpp:373`, debug).
  Re-calling it logs `== CRASH == [objpool], objpool timer already started` (`0x16b`).

### Reload

* `Daemon::Reload` wrapper `FUN_7ff7c8fc4ae0` (RVA `0x44ae0`, `Daemon.cpp:0x16a`):
  if state != 4 logs `[%s], reload failed; not running` (line 362); otherwise state **9
  (RELOADING)**, vtable `+0x70` call, then state 4 again on success.
* MarketAgent reload `FUN_7ff7c8f86c40` (RVA `0x6c40`, `MarketAgent.cpp:0x2a7`–`0x2ba`):
  rebuilds the `gamed-list.config.xml` path from `config-path`, reloads the world list with
  `FUN_7ff7c8fbe260`, and logs either
  `[agent], reload fail; fail to make world config file path, configPath:%s, configFileName:%s`
  (line 688/`0x2b0`), `[agent], reload fail; setup world list fail, worldConfigFileName:%s`
  (line 693/`0x2b5`), or `[agent], reload ok` (line 698/`0x2ba`, level notice).

### Cooldown / graceful shutdown

* `Daemon::Cooldown` wrapper `FUN_7ff7c8fc4c00` (RVA `0x44c00`, `Daemon.cpp:399`):
  if state != 4 logs `[%s], cooldown failed; not running`; otherwise state **7
  (COOLDOWNING)**, vtable `+0x78` call, state **8 (COOLDOWNEND)** on success.
* MarketAgent cooldown `FUN_7ff7c8f86e90` (RVA `0x6e90`, `MarketAgent.cpp:0x2e7`–`0x2fa`):
  duplicate call → `[agent], already cooldown` (line 743) and no-op; otherwise level-notice
  `[agent], cooldown` (line 747), clears agent `+0x732` (stop accepting work), allocates a
  `0x60`-byte timer (vtable `0x7ff7c8fe0bd0`) at `DAT_7ff7c90166d8`, and waits on the
  transaction manager with a budget of **`transaction-timeout * 2`** (60000 ms here):
  `[agent], waiting remain transaction job` (line 756) or
  `[agent], waiting remain transaction job fail` (line 761).
* `FUN_7ff7c8f86d80` (RVA `0x6d80`, `MarketAgent.cpp:0x2c5`–`0x2db`) is the completion
  callback: `[agent], report transaction job success` (line 709) / `...finished abnormally...`
  (line 713); then either
  `[agent], there is no remain job. u may SHUTDOWN SAFELY` (line 721) or
  `[agent], there are %d remain job. u may SHUTDOWN UNSAFELY or retry COOLDOWN` (line 725);
  it releases the cooldown timer and sets daemon state **8** through console `+0x40`.

### Shutdown

`FUN_7ff7c8f868a0` (RVA `0x68a0`, `MarketAgent.cpp:0x28d`–`0x2a7`):

1. If proxy enabled (`config +0x40 == 1`), closes port id 6 then 5; always closes port id 5
   (marketreader) if present.
2. For modes 0/1 closes ports 1 (world), 2 (cachegate), 3 (postoffice), 4 (marketdealer);
   for mode 2 closes port 1 then 5.
3. Frees the world manager (`FUN_7ff7c8fbe1a0`), transaction manager (`FUN_7ff7c8f83ae0`),
   auth manager and proxy transaction manager.
4. Logs `[agent], shutdown` (`MarketAgent.cpp:679` = `0x2a7`, debug) with the uptime
   `DaemonMillis() - daemon->startTick`.
