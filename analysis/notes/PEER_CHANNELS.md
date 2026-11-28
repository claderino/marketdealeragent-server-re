# Peer channels, routing envelopes, ProxyTransaction and TransactionJob

Scope: the decompiled pseudo-code in `analysis\decomp\*.c` for the four outbound peer
channels (`MarketReaderChannel`, `MarketDealerChannel`, `PostOfficeChannel`,
`CacheGateChannel`), their packet handlers, `CacheEconomyPacketHandler`,
`ProxyTransaction`, `TransactionJob`; cross-checked against the static command tables
in the dumped image and `analysis\app_strings.txt`.

Conventions used below:

* Image base is `0x7ff7c8f80000`. A full VA quoted in the decompilation is written as
  `VA/RVA`, e.g. `0x7ff7c8fa0770/0x20770`. RVA-only values are plain hex with an
  `RVA` prefix.
* Packet field format characters are little-endian, one char per field
  (`MarketAgent/src/BloodLib/PacketFormat.h`): `c`,`Q` = 1 byte; `h`,`E`,`U`,`C`,`u` = 2 bytes;
  `i`,`d`,`f` = 4 bytes; `q` = 8 bytes; `o` = 16 bytes; `s` = u16 count + UTF-16LE;
  `b`,`K` = u16 count + bytes; `P` = property; `;` = repeat-block end.
* The compose wrappers `FUN_7ff7c8fc0150` (RVA `0x40150`) and
  `FUN_7ff7c8fc8060` (RVA `0x48060`) take the **command id as their third argument**;
  that value is also the first field written by the format. Ghidra prints it where a
  `len` parameter would be, but the underlying engine `FUN_7ff7c8fcb980` is passed
  `-1` and walks the whole format string. Decompose wrappers: `FUN_7ff7c8fc0580`
  (`0x40580`, simple format) and `FUN_7ff7c8fc0620` (`0x40620`, packet-descriptor/PDR
  based; its third argument is the number of leading fields to read from the PDR).
* Every "session authed" gate is `session_ptr = session->+0xc0` and
  `session->+0xd0 == 0`; "connected" gate for a peer session is state at `+0x50 == 5`
  and the socket at `+0x40`, `+8 != -1`. Log helper is
  `FUN_7ff7c8fc3dd0(level, file, line, format, tag, ...)`; level `0` = error/crash,
  `1` = info, `3` = debug.
* Global agent state: config block at `DAT_7ff7c90166d0 + 0x728`
  (RVA `0x94728`); our wid at `DAT_7ff7c90166d0 + 0x730`; proxy/world mode at
  `+0x40`. Job managers at `agent+0x820` (job-by-account-id) and `agent+0x830`
  (transaction-by-id); search-transaction timer list at `agent+0x828`.

---

## 0. Channel construction in `MarketAgent.cpp`

`FUN_7ff7c8f85a10` (RVA `0x5a10`) opens the peer ports and creates the channel objects:

| Peer | Config port | Config wid | Connect/disconnect function (RVA) | Hello sender (RVA) | Manager/channel object |
|---|---|---|---|---|---|
| CacheGate | `+0x5c` | `+0x58` | `0x8ac00` / `0x8b380` | hello inside `0x8ac00`, `0xadd0` | `agent+0x800`, local object 0x140 bytes |
| PostOffice | `+0x50` | `+0x4c` | `0xab1b0` / `0xae40` | `0xb380` | `agent+0x808`, local object 0x140 bytes |
| MarketDealer | `+0x68` | `+0x64` | `0x939b0` / `0x93630` | `0x93b80` | `agent+0x810`, local object 0x140 bytes |
| MarketReader | `+0x74` | `+0x70` | `0x205a0` / `0x20280` | `0x20770` | `agent+0x818`, local object 0x140 bytes |
| World (client) | `+0x3c` | `+0x38` | `0xfc9dc0` call sites | n/a | `agent+0x740` |

Each peer connection is created with `FUN_7ff7c8fcae30(channel, mode, port, wid)`
(modes seen: CacheGate `2`, PostOffice `3`, MarketDealer `4`, MarketReader `5`) and
then waits on an event with a 1000 ms timeout. Failure strings, all at level 0 with
tag `[channel]` from `MarketAgent\MarketAgent.cpp`: `make hello event fail`
(lines `0x1c4`/`0x1d4`/`0x204`/`0x28` in the respective channel files),
`make session fail`, `wait hello event fail`, `service not available`; success:
`[agent], init cachegate channel ok` (RVA `0x5f390`, line `0x1ca`),
`[agent], init postoffice channel ok` (`0x5f430`, `0x1da`),
`[agent], init marketdealer channel ok` (`0x5f4f0`, `0x1ea`),
`[agent], init marketreader channel ok` (`0x5fd80`, `0x20a`).

---

## 1. MarketReader channel (RVA `0x20c0`–`0x20d60`)

### Connection setup

* Reconnect/connect: `FUN_7ff7c8fa05a0` (RVA `0x205a0`). On disconnect it logs
  `marketreaderd disconnected %d(%s:%d)` (RVA `0x722e0`, level 1 via
  `FUN_7ff7c8f8b690`), unregisters the session from the service list
  (`DAT_7ff7c90166f0 + 0x10`, list at `+0x60`..`+0x278`), creates the hello event,
  calls `FUN_7ff7c8fcae30(..., 5, port, wid)`, waits 1000 ms, then requires
  `channel->+0x28 == 1` ("service not available" otherwise).
* `FUN_7ff7c8fa0140` (`0x20140`) logs `... marketReader connect without channel`
  (RVA `0x72150`, line `0x26`) when `session->+0xc0` is null/authed-invalid;
  otherwise logs `connect`/`reconnect` (lines `0x2b`/`0x2d`) and calls the hello
  sender `FUN_7ff7c8fa0770`.
* Hello packet `FUN_7ff7c8fa0770` (`0x20770`), compose format **`hhhh`**:
  `cmd = 1`, `marketreader-packet-version = 0xb (11)`,
  `economy-common-packet-version = 0xa (10)`, `agent-wid = *(short*)(DAT+0x730)`.
  Success log at level 1, `Source\MarketReaderChannel.cpp` line `0xb4`
  (RVA `0x72330`): `send, cmd:%d, marketreader-packet-version:%d,
  economy-common-packet-version:%d, agent-wid:%d`.
* Close `FUN_7ff7c8fa0280` (`0x20280`): sets service flag 0, removes from service
  list, logs `close` (line `0x3a`), `marketReader disable service` (line `0x3f`,
  RVA `0x721e0`), and `marketReader try reconnect` (line `0x43`, RVA `0x72260`)
  when called with the reconnect flag.

### Handler table and commands

Dispatch is `FUN_7ff7c8f83020(..., cmd, 0, table_A = 0x7ff7c90149f0/RVA 0x949f0,
table_B = 0x7ff7c9014a40/RVA 0x94a40)` in `FUN_7ff7c8fa0470` (RVA `0x20470`).
Index = raw 16-bit command at packet `+2`. Non-zero table entries (verified from the
dumped image):

| cmd | handler RVA | meaning / handler function |
|---|---|---|
| 2 | `0x20d80` | hello ok |
| 3 | `0x20e30` | hello fail (`hh` = reason) |
| 5 | `0x20fb0` | search-item response (ok path) |
| 6 | `0x21970` | search-item fail |
| 8 | `0x21e60` | lowest-price notification |
| 9 | `0x22110` | lowest-price request fail |
| 15 | `0x20fb0` | same search-item handler, second command number |
| 21+ | `0x5d338`, `0x5d328`, … | shared/generic stubs in table B |

* `FUN_7ff7c8fa0d80` (`0x20d80`): sets `session+0x4 = 1`, signals hello event
  (`+0x6`), log `hello ok` (RVA `0x6f9c0`), line `0x21`.
* `FUN_7ff7c8fa0e30` (`0x20e30`): decomposes **`hh`** into `reason` and `status`;
  logs `hello fail packet decompose fail` (line `0x35`) or `hello fail, reason:%d`
  (line `0x3a`, RVA `0x6bf30`); signals the hello event.
* Unknown command: `handle fail, no such cmd, cmd:%d` (line `0x6e`, RVA
  `0x6bd80`), level 0.

### Outbound packets

* `FUN_7ff7c8fa0870` (RVA `0x20870`), **cmd 4** (search items request). Compose
  string: **`hqhqQQQQiqqqCqQhsqqqqQqiQiis;`**. First fields (from the call site) are
  `cmd=4`, a 64-bit id, a 16-bit wid, another 64-bit id, followed by the GUID
  (`Q,Q,Q,Q`), `i`, `q,q,q`, a repeat block (`C … ;`) with per-item fields
  `q,Q,h,s,q,q,q,q,Q,q,i,i,q,i,i,s`, then `s` strings. Failure logs at lines
  `0xbf` ("send fail, not connected, cmd:%d"), `0xd6` ("send fail, compose fail"),
  success at `0xdc` ("send, cmd:%d"); all with file `Source\MarketReaderChannel.cpp`.
* `FUN_7ff7c8fa0b00` (RVA `0x20b00`), **cmd 7** (retrieve instant-sale lowest
  price). Compose string **`hqhi`**: `cmd=7`, `tid (q)`, `wid (h)`, `item-data-id
  (i)`. Logs: line `0xef` not connected, `0xf9` compose fail, `0xff` send ok.

### Inbound handler detail (`MarketReaderPacketHandler.cpp`)

* Search response `FUN_7ff7c8fa0fb0` (RVA `0x20fb0`, cmd 5): decompose format
  **`hiqhQiqqqQiqqqCqQhsqqqqQqiQiis;`** (first fields `cmd`, `i`, `tid(q)`, `wid(h)`,
  then GUID `Q…`, `search-data-id(i)`, `search-item-count(q)`, repeated item block).
  Looks up the proxy transaction by `tid` via
  `FUN_7ff7c8fae0c0(DAT+0x830, tid)`; requires `(guid_lo|guid_hi)!=0` and both
  session pointers non-null; decomposes each repeated item with format index `0xf`
  of a PDR (`FUN_7ff7c8fc1320(packet, 0xf, item, item+8)`), then delivers to the
  requesting session: in proxy mode `FUN_7ff7c8fac5c0` (RVA `0x2c5c0`, client packet
  cmd **12**), otherwise `FUN_7ff7c8fbc3e0` on the world channel. Fail path calls
  `FUN_7ff7c8facd10` (client cmd **13**) or `FUN_7ff7c8fbcc00` (world).
  Logs: `decompose packet fail` line `0x7f`; `get proxyTran fail` `0x89`;
  `invalid parameter, ack to proxy failcmd` `0x95`; `decompose fail packet bodycmd`
  `0xb8`; `send searchitemfail fail` `0xc9`; `recv, … search-data-id:%d,
  search-item-count:%d` `0xd8` (RVA `0x729d0`); `send searchitemok fail` `0xde`;
  `searchitemok send, gameaccountid:0x%.16I64Xcmd…` `0xf5` (RVA `0x72cc0`);
  `failed to get channel world` `0xe7`; `send searchitemok fail` `0xed`;
  cleanup `0x102`.
* Search fail `FUN_7ff7c8fa1970` (RVA `0x21970`, cmd 6): decompose **`hqhE`**
  (`cmd`, `tid`, `wid`, `fail-reason`), lookup transaction, deliver
  searchitemfail to the same session, log `recv, … fail-reason:%d` line `0x123`
  (RVA `0x72df0`), `can not find transaction` `0x14d`, `invalid proxy tran info`
  `0x158` (RVA `0x72f70`), `failed to get worldchannel` `0x166`,
  `failed to send search item fail` `0x16c`, `send ok` `0x174`, cleanup `0x179`.
* Lowest-price ok `FUN_7ff7c8fa1e60` (RVA `0x21e60`, cmd 8): decompose
  **`hqhiq`** (`cmd`, `tid`, `wid`, `item-data-id`, `lowest-price`), forwards to
  world channel with `FUN_7ff7c8fbdc10`; logs `decompose fail` `0x197`,
  `recv, … lowest-price:%I64d` `0x19c` (RVA `0x733c0`), `find world fail` `0x1a6`,
  `cmd:%d send fail` `0x1a1`.
* Lowest-price fail `FUN_7ff7c8fa2110` (RVA `0x22110`, cmd 9): decompose
  **`hqhiE`** (`cmd`, `tid`, `wid`, `item-data-id`, `fail-reason`), forwards with
  `FUN_7ff7c8fbde20`; logs `recv, … fail-reason:%d` `0x1c5` (RVA `0x734a0`),
  `find world fail` `0x1df`, `cmd:%d send fail` `0x1da`.
* All four handlers begin with the authed-session check and log
  `not authed session` at level 0 (lines `0x46`, `0x10f`, `0x187`, `0x1b0`;
  shared RVA `0x6e670`).

---

## 2. MarketDealer channel (RVA `0x13470`–`0x1fe90`)

### Connection setup

* Reconnect `FUN_7ff7c8f939b0` (RVA `0x139b0`): hello event, mode `4`, waits 1000 ms
  for `+0x28 == 1`; log `marketdealerd disconnected %d(%s:%d)` (RVA `0x6f4a0`).
  Connect errors: `marketDealer connect without channel` (RVA `0x6f310`, line
  `0x3a`), `connect`/`reconnect` (lines `0x2b`/`0x2d`), `close` (`0x3e`),
  `marketDealer disable service` (`0x43`, RVA `0x6f3a0`), `marketDealer try
  reconnect` (`0x47`, RVA `0x6f420`).
* Hello `FUN_7ff7c8f93b80` (RVA `0x13b80`), compose **`hhhhhQ`**:
  `cmd=1`, `marketdealer-packet-version=0xe (14)`, `marketagent-packet-version=8`,
  `economy-common-packet-version=0xa (10)`, `agent-wid=DAT+0x730`,
  `connectionType=1` (u64). Log at level 1, line `0xd2`:
  `send, cmd:%d, marketdealer-packet-version:%d, marketagent-packet-version:%d,
  economy-common-packet-version:%d, agent-wid:%d, connectionType:%d`.

### Dispatch and tables

`FUN_7ff7c8f93820` (RVA `0x13820`) reads cmd at packet `+2`. If `cmd < 0xc00` it
uses `table_A = 0x7ff7c9014cf0/RVA 0x94cf0`, `table_B = 0x7ff7c9014f50/RVA 0x94f50`;
if `cmd >= 0xc00` it subtracts `0xc00` and uses `table_C = 0x7ff7c90151d8/RVA
0x951d8`, `table_D = 0x7ff7c9015200/RVA 0x95200`. Unknown: `handle fail, no such
cmd, cmd:%d` (line `0x87`). Non-zero primary entries:

| cmd | handler RVA | cmd | handler RVA |
|---|---|---|---|
| 2 | `0x17d20` hello ok | 3 | `0x17dd0` hello fail |
| 5 | `0x17f50` sale-info ok | 6 | `0x184a0` sale-info fail |
| 8 | `0x18740` bid-info ok | 9 | `0x18c70` bid-info fail |
| 11 | `0x18ef0` bid-rank ok | 12 | `0x193d0` bid-rank fail |
| 14/15 | `0x19660`/`0x198f0` | 17/18 | `0x19b70`/`0x19dd0` |
| 20/21 | `0x1a050`/`0x1a2b0` | 23/24 | `0x1a520`/`0x1a780` |
| 26/27 … 74/75 | successive ok/fail pairs `0x1aa00`/`0x1ac60` … `0x1fba0`/`0x1fe20` | 81/84 | `0x17f50`/`0x18740` (duplicate ok handlers) |

The ok/fail pairs after cmd 14 are job-acknowledgement handlers keyed by
`service-tid` (see below).

### Outbound packets (all via `FUN_7ff7c8fc0150`, connected gate + compose-fail
+ log pattern `send`/`send fail, compose fail`/`send fail, not connected, cmd:%d`)

| Sender RVA | cmd | compose format |
|---|---|---|
| `0x13ca0` | `0xd` (13) | `hqQhqossqii` (sale registration/info) |
| `0x13f60` | `0x10` (16) | `hqqq` |
| `0x141a0` | `2` | `hiqqqqiQcccQqihiiccs` (sale item block; `sale_item is NULL` error at line ~`0x1c4`) |
| `0x14880` | `0x16` (22) | `hqqqq` |
| `0x14ac0` | `0x19` (25) | `hqqq` |
| `0x14d00` | `0x1c` (28) | `hqqhqossq` |
| `0x14fa0` | `0x1f` (31) | `hqqqq` |
| `0x151e0` | `0x22` (34) | `hqqqqq` |
| `0x15430` | `0x25` (37) | `hqqqqqq` |
| `0x15690` | `0x28` (40) | `hqqqq` |
| `0x158d0` | `0x2b` (43) | `hqqhqossq` |
| `0x15b70` | `0x2e` (46) | `hqqqq` |
| `0x15db0` | `0x31` (49) | `hqqqqq` |
| `0x16000` | `0x34` (52) | `hqq` |
| `0x16230` | `0x37` (55) | `hqq` |
| `0x16460` | `0x3a` (58) | `hqq` |
| `0x16690` | `0x3d` (61) | `hqq` |
| `0x168c0` | `0x40` (64) | `hqqq` |
| `0x16b00` | `0x43` (67) | `hqq` |
| `0x16d30` | `4` | `hqhqQQqc` |
| `0x17000` | `7` | `hqhq` |
| `0x17660` | `0x46` (70) | `hqhq` |
| `0x17290`, `0x178e0` | variable | multi-block compose for reservation lists (logs `compose reservation-list fail`) |

### Inbound handlers (`MarketDealerPacketHandler.cpp`)

* Hello: `0x17d20` sets service flag and logs `hello ok` (line `0x21`);
  `0x17dd0` decomposes **`hh`** and logs `hello fail, reason:%d` (line `0x3a`).
* `0x17f50` (cmd 5) decompose PDR index 7 with the sale-info format, then each
  repeated sale-info with index 6 and each saleItem with index 6; log strings
  `decompose packet fail, … seller-pcdbid:0x%.16I64X, sale-info-count:%d`
  (RVA `0x6fd70`), `saleInfo decompose fail`, `saleItem decompose fail`,
  `recv, … sale-info-count:%d` (RVA `0x6fd70`, line `0xc8`), `find world fail`,
  `ack to world fail`, `not authed session`.
* `0x18740` (cmd 8) analogous for bid info: PDR index 3 for the header, index 8
  for `bidInfo`, index 6 for `saleItem`; log `bid-info-count:%d` (RVA `0x702f0`).
* `0x184a0` (cmd 6) decompose **`hqhqQQqcE`** (`cmd`, `tid`, `wid`, `seller-pcdbid`,
  GUID, `fail-reason`); `0x18c70` (cmd 9) **`hqhqE`**; `0x18ef0` (cmd 11) uses a
  PDR with index 3 and per-rank PDR index 2; `0x193d0` (cmd 12) **`hqhqE`**.
* Job acks (cmd 14 onward): very regular pattern. Each ok handler decomposes
  **`hq`**, **`hqq`** or **`hqqq`** (`cmd`, `service-tid`, optional id), looks up
  the job in `DAT+0x820` via `FUN_7ff7c8f83d20`, delivers the event through
  `FUN_7ff7c8f83f10`/`FUN_7ff7c8f83fc0`, and logs:
  `recv, ok, service-tid:0x%.16I64X[, sale-id|bid-id|purchase-id:0x%.16I64X]`
  (RVAs `0x70750`, `0x70b70`, `0x70f60`, `0x711b0`, …). Each fail handler
  decomposes **`hqE`** (or `hqqE`) and logs `recv, fail, service-tid:0x%.16I64X,
  fail-reason:%d` (RVAs `0x70980`, `0x70d40`, `0x713a0`, …). Missing job:
  `no such job, …`. The final pair `0x1f100` logs `… reason:%d`.

---

## 3. PostOffice channel (RVA `0x2ac70`–`0x2acf0`)

### Connection setup

* Reconnect `FUN_7ff7c8fab1b0` (RVA `0x2ab1b0`): hello event, mode `3`, waits
  1000 ms; log `postofficed disconnected %d(%s:%d)` (RVA `0x7c8c0`).
* Connect `FUN_7ff7c8faacf0` (`0x2acf0`) logs `connect without channel` (RVA
  `0x6bb60`, line `0x2a`), `connect`/`reconnect` (lines `0x2f`/`0x31`) then sends
  the hello. Close `FUN_7ff7c8faae40` (`0x2ae40`) logs `close` (`0x3e`),
  `disable service` (`0x43`), `try reconnect` (`0x47`).
* Hello `FUN_7ff7c8fab380` (RVA `0x2b380`), compose **`hhhhhQ`** with arguments
  seen at the call site: `cmd = 1`, channel connection type (channel object
  `+0x3c`), config `+0x50` (u32), `0xa`, `DAT+0x730` (agent wid), config `+0x54`
  (u16). Success log level 1, line `0xbc` (RVA `0x7c910`):
  `send, cmd:%d, postoffice-packet-version:%d, postofficeagent-packet-version:%d,
  economy-common-packet-version:%d, connection-type:%d`.

### Dispatch and commands

`FUN_7ff7c8fab030` (RVA `0x2b030`) uses two handler ranges installed on the channel
object (pointers at `+0x10`/`+0x28`, index offsets at `+0x38`/`+0x20`; the second
range is set with a base offset of `10` in `MarketAgent.cpp` at RVA `0x5a10`). Raw
cmd at packet `+2` indexes the appropriate list; unknown command logs
`handle fail, no such cmd, cmd:%d` (line `0x76`).

| Handler RVA | cmd behavior |
|---|---|
| `0x2abb50` | hello ok: sets service flag at session `+0x5 = 1`, logs `enable service` (RVA `0x6bed0`), line `0x26` |
| `0x2abc60` | hello fail: decompose **`hh`**, log `hello fail, reason:%d`, line `0x39` |
| `0x2abda0` | receipt ok: decompose **`hqq`** (`cmd`, `service-tid`, `receipt-id`), look up job in `DAT+0x820` via `FUN_7ff7c8f83d20`, log `[tranjob],…,recv, service-tid:0x%.16I64X, receipt-id:0x%.16I64X` (RVA `0x7cce0`), deliver via `FUN_7ff7c8f83f10` with local event descriptor `0x1000001`, release job, line `0x5b` |
| `0x2ac010` | receipt fail: decompose **`hqqE`** (adds `reason:%d`), same job lookup/delivery, event descriptor `0x1000002`, logs `no such job, … reason:%d` (line `0x79`) and `[tranjob] … reason:%d` (line `0x7e`, RVA `0x7cf50`) |

CRASH variants of `not authed session` are at lines `0x21`/`0x32` with crash-tag
`0x7ff7c8ffcb00` (RVAs `0x7ca80`). No other data packets are sent to PostOffice by
this module; the only outbound traffic is the hello plus the job-issued
registration requests generated by the transaction jobs (see `TransactionJob`).

---

## 4. CacheGate channel and cache traffic (RVA `0xac00`–`0xc980`)

### Connection setup

* Reconnect `FUN_7ff7c8f8ac00` (RVA `0xac00`): hello event, mode `2`, waits 1000 ms;
  log `cache-gate disconnected %d(%s:%d)` (RVA `0x6b820`).
* Connect `FUN_7ff7c8f8b240` (`0xb240`): logs `connect without channel` (RVA
  `0x6bb60`, line `0x94`), `connect`/`reconnect` (`0x99`/`0x9b`) then calls hello
  `FUN_7ff7c8f8add0`. Close `FUN_7ff7c8f8b380` (`0xb380`): `close` (`0xa8`),
  `disable service` (`0xad`, RVA `0x6bcc0`), `try reconnect` (`0xb1`, RVA `0x6bd20`).
* Hello `FUN_7ff7c8f8add0` (RVA `0xadd0`), compose **`hhhh`**:
  `cmd=1`, `cachegate-packet-version=4`, `economy-common-packet-version=0xa (10)`,
  `agent-wid=DAT+0x730`. Success log line `0x59` (RVA `0x6bda0`):
  `[channel], 0x%.16I64X, %I64d, send, cmd:%d`.

### Dispatch

`FUN_7ff7c8f8b570` (RVA `0xb570`) uses `table_A = 0x7ff7c9015280/RVA 0x95280`,
`table_B = 0x7ff7c90152d0/RVA 0x952d0`, offset 0; command table entries:

| cmd | handler RVA | meaning |
|---|---|---|
| 1 | `0xb6c0` | invalid cmd (CRASH, `invalid cmd, cmd:%d`, line `0x1e`, tag `0x7ff7c8febe80`) |
| 2 | `0xb7d0` | hello ok → sets `session+0x2c = 1`, log `enable service` (`0x28`) |
| 3 | `0xb880` | hello fail, decompose **`hE`**, log `hello fail, reason:%d` (`0x36`, RVA `0x6bf30`) |
| 4 | `0xb960` | routing envelope, r-fields first |
| 5 | `0xc2e0` | routing fail / r-envelope with reason |
| 6 | `0xc790` | `invalid call` (`0x120`) |
| 7 | `0xc830` | `not support` (`0x128`) |
| 8 | `0xc8d0` | `not supprot` (`0x130`) — spelling as in binary |
| 9, 19 | `0xbe10` | routing envelope, e-fields first |

`FUN_7ff7c8f8b960` (RVA `0xb960`, cmd 4) decomposes the first 7 fields of PDR format
**`hhhqhqhhhq`**, checks `r-to` against `DAT+0x730` (crash `wrong destination` if
mismatch, line `0x5e`), logs `recv, r-cmd/r-from/…/e-tid` (line `0x5b`, RVA `0x6c100`),
logs `handle start, e-cmd:%d` (`0x6d`, RVA `0x6c3d0`), dispatches the **inner**
handler from table B at `0x952d0` indexed by `e-cmd`, then logs `handle end, e-cmd:%d`
(`0x6f`, RVA `0x6c440`). Decompose failure logs the same field list at line `0x57`
(RVA `0x6bfa0`). `FUN_7ff7c8f8be10` (RVA `0xbe10`, cmd 9/19) is the same with PDR
format **`hihhqhqhhhq`** (a leading 2-byte + 4-byte header before the envelope)
and lines `0xa9`, `0xaf`, `0xb2`, `0xc2`, `0xc8` (200).

`FUN_7ff7c8f8c2e0` (RVA `0xc2e0`, cmd 5) decomposes PDR format **`hhhqhqE`** (six
envelope fields plus reason), logs `recv, r-…, reason:%d` (line `0xea`, RVA `0x6c660`),
looks up the job in `DAT+0x820` by `r-tid`, logs `[tranjob] … r-…, reason:%d`
(line `0xf4`, RVA `0x6c800`), and maps `r-hint` to an event descriptor and removes
the job: `0x40a → 2`, `0x40d → 5`, `0x410 → 8`, `0x413 → 0xb` (all with `local_a8=1`
and `FUN_7ff7c8f83f10`). Unrecognized hint logs `relay fail unhandled, r-hint:%d`
(line `0x114`, RVA `0x6c900`).

### CacheGate outgoing relay packet

`FUN_7ff7c8f8aea0` (RVA `0xaea0`) sends two composed forms:

* PDR setup string **`hhhqhq`** with first fields limited to `cmd=4` plus the
  local wid; failure log `send fail, compose fail, cmd:%d` (line `0x6d`).
* Full relay compose **`hhhqhqqcq`** with command id `0x40a (1034)`:
  `cmd`, `r-from`, `r-to`, `r-tid(q)`, `r-hint`, `r-reserved(q)`,
  then `q`, `c`, `q`. Success log line `0x7c`; compose-fail `0x76`;
  not-connected log at line `99` (decimal as written).
  The same `0x40a`/`0x40d`/`0x410`/`0x413` constants reappear as `r-hint`
  values in the relay-fail handler above.

### `CacheEconomyPacketHandler.cpp` (RVA `0x88cf0`–`0x8abd0`)

This handler set covers the reply/ack traffic that arrives over the cachegate peer.
All handlers first decompose a PDR with format **`hhhqhqhhhq`** (or a prefix of it),
look up the job in `DAT+0x820` by the `e-tid`/job-id field, then call
`FUN_7ff7c8f83f10(manager, job, event-descriptor)` to finish it. Selected handlers:

| RVA | PDR format | Logged fields (decompose/recv) | Event id | Line numbers |
|---|---|---|---|---|
| `0x88e30` | `hhhqhqhhhqEh` (11 fields, PDR index 6) | `e-cmd,e-from,e-to,e-tid,reason,req-cmd` | crash if unhandled (`0x7ff7c8fea620`) | `0x3e`,`0x43`,`0x47`,`0x6d`,`0x71` |
| `0x89230` | `hhhqhqhhhq` (index 4) | `e-cmd,e-from,e-to,e-tid` | `1` | `0x8a`,`0x8f`,`0x93`,`0x9a` |
| `0x894c0` | `hhhqhqhhhqE` (index 5) | `e-…,reason` | `2` | `0xb1`,`0xb6`,`0xba`,`0xbf`,`0xc3` |
| `0x89800` | `hhhqhqhhhqqq` (index 6) | `e-…,tid,pcdbid` | `4` | `0xdb`,`0xe0`,`0xe4`,`0xe9`,`0xed` |
| `0x89b60` | `hhhqhqhhhqqE` (index 6) | `e-…,tid,reason` | `5` | `0x105`,`0x10a`,`0x10e`,`0x113`,`0x117` |
| `0x89ec0` | `hhhqhqhhhqq` (index 4) | `e-…` | `7` | `0x12e`,`0x133`,`0x137`,`0x13c`,`0x140` |
| `0x8a1d0` | `hhhqhqhhhqqE` (index 6) | `e-…,tid,reason` | `8` | `0x158`,`0x15d`,`0x161`,`0x166`,`0x16a` |
| `0x8a530` | `hhhqhqhhhq` (index 5) | `e-…,receipt-id` | `10` | `0x182`,`0x187`,`0x18b`,`0x190`(400),`0x194` |
| `0x8a860` | `hhhqhqhhhqE` (index 5) | `e-…,reason` | `11` | `0x1ab`,`0x1b0`,`0x1b4`,`0x1b9`,`0x1bd` |

Every handler logs `no such job, job-id:0x%.16I64X` (level 0) when the lookup fails,
and `[tranjob],0x%016I64X, %d(%s), %d,recv, e-…` (level 1) on success. Two trailing
stubs `0x8aba0`/`0x8abd0` just log `not support packet command` (lines `0x1c4`,
`0x1ca`). Misaligned/invalid commands use the shared `invalid call` stubs `0x8cf0`,
`0x8d90`.

---

## 5. The routing envelope (`r-*` / `e-*`)

The cachegate relay packets carry two nested envelopes. The canonical full format
string is **`hhhqhqhhhq`** (also seen with the trailing `E`, `q`, `i` variants above).
Field order, byte width and cumulative offset:

| # | Name | Format | Bytes | Offset | Log placeholder |
|---|---|---|---|---|---|
| 1 | `r-cmd` | `h` | 2 | 0 | `r-cmd:%d` |
| 2 | `r-from` | `h` | 2 | 2 | `r-from:%d` |
| 3 | `r-to` | `h` | 2 | 4 | `r-to:%d` |
| 4 | `r-tid` | `q` | 8 | 6 | `r-tid:0x%.16I64X` |
| 5 | `r-hint` | `h` | 2 | 14 | `r-hint:%d` |
| 6 | `r-reserved` | `q` | 8 | 16 | `r-reserved:0x%I64d` |
| 7 | `e-cmd` | `h` | 2 | 24 | `e-cmd:%d` |
| 8 | `e-from` | `h` | 2 | 26 | `e-from:%d` |
| 9 | `e-to` | `h` | 2 | 28 | `e-to:%d` |
| 10 | `e-tid` | `q` | 8 | 30 | `e-tid:0x%.16I64X` |

Full envelope = **38 bytes**, all little-endian, no padding. `r-*` is the outer
(cachegate-to-cachegate) routing header; `e-*` is the inner (economy/service)
header consumed by `CacheEconomyPacketHandler`. The relay-originated variant omits
`e-from/e-to/e-cmd` and uses `hhhqhqqcq` (`cmd,r-from,r-to,r-tid,r-hint,r-reserved,
q,c,q`) for the outbound direction. The `0xbe10` handler uses the PDR string
`hihhqhqhhhq`, i.e. the same fields preceded by a 2-byte plus 4-byte header/
fragment prefix.

Read paths:

* `0xb960`: PDR string `hhhqhqhhhq`, decompose count `7` → reads fields 1–7
  (through `e-cmd`) and dispatches inner handlers by `e-cmd` from table `0x952d0`.
* `0xbe10`: PDR string `hihhqhqhhhq`, decompose count `7` → same logical fields
  after the `hi` prefix.
* `0xc2e0`: PDR string `hhhqhqE`, decompose count `6` → outer envelope only;
  `r-hint` then selects the completion event id.
* Cache-economy handlers: PDR strings `hhhqhqhhhq*` with decompose counts 4–6 →
  `e-*` fields only (the inner header).

Exact log strings for these paths (RVA → text, file `Source\CacheGatePacketHandler.cpp`):
`0x6bfa0` decompose fail with full `r-*`/`e-*` list; `0x6c100` recv with same list;
`0x6c250` CRASH `wrong destination`; `0x6c3d0` `handle start, e-cmd:%d`;
`0x6c440` `handle end, e-cmd:%d`; `0x6c4b0` `handle fail, no such e-cmd, e-cmd:%d`;
`0x6c54e`/`0x6c660` outer envelope + reason; `0x6c800` `[tranjob] … r-* … reason`;
`0x6c900` `relay fail unhandled, r-hint:%d`.

---

## 6. ProxyTransaction: job-id → requesting session, replies, errors, timeouts

Managers are initialized in `FUN_7ff7c8f85a10` (RVA `0x5a10`):
`FUN_7ff7c8fad140` (RVA `0x2d140`) on `agent+0x828` and
`FUN_7ff7c8fada90` (`0x2da90`) on `agent+0x830`, each sized by config `+0x30`.
They allocate two index vectors (node stride `0x20`, map stride `0x28`, counts at
`+0x18`/`+0x20`). Re-initializing a non-empty manager triggers
`== CRASH == [proxy transaction manager], list already exists.`
(lines `0x34`/`0xf1`, RVA `0x7d8e0`, tag `0x7ff7c8ffd8a0`).

Transaction object layout used by the reply paths (offsets relative to object):

| Offset | Meaning |
|---|---|
| `+0x18` (index 3) | transaction id / `tid` (the `job-id` echoed by peers) |
| `+0x20` (index 4) | game-account GUID first dword |
| `+0x28` (index 5) | remaining 12 bytes of the GUID |
| `+0x30` (index 6) | requesting client session pointer |

Lookup helper `FUN_7ff7c8fae0c0` (RVA `0x2e0c0`, in `Packet.cpp.c`) resolves
`tid` against the manager at `DAT+0x830`; job cleanup by GUID is
`FUN_7ff7c8fad950` (RVA `0x2d950`, `Session.cpp.c`) on `DAT+0x828`.

Flow:

1. A client search request (proxy cmd `0xb`–`0xe`, handled by
   `FUN_7ff7c8fac3d0` at RVA `0x2c3d0` and `MarketSearchServicePacketHandler`)
   creates a transaction holding `tid`, GUID and the client session, then sends
   cmd 4 (with `tid`, `wid`, GUID and search criteria) to MarketReader.
2. MarketReader cmd 5/6 arrives; `FUN_7ff7c8fa0fb0`/`FUN_7ff7c8fa1970` resolve
   `tid` via `FUN_7ff7c8fae0c0`, reject if GUID or session is null
   (`invalid proxy tran info`), and deliver using the stored session:
   * success → `FUN_7ff7c8fac5c0` (RVA `0x2c5c0`, proxy client cmd `0xc`),
     compose format `hioqiiiqiiiqCqQQhsiiiiQqiiib;`, log `send ok, cmd:%d,
     game-account-id:…` at line `0xd8`;
   * failure → `FUN_7ff7c8facd10` (RVA `0x2cd10`, proxy client cmd `0xd`),
     compose format `hoqE` (`cmd`, GUID pair, `reason`), logs `send ok, cmd:%d,
     game-account-id:…, pcdbid:…, reason:%d` at line `0xf5` (RVA `0x7d7c0`),
     compose-fail `0xf0` (RVA `0x7d6c0`), invalid-session `0xe6`
     (RVA `0x7d5b0`).
   In non-proxy ("world") mode the equivalents are `FUN_7ff7c8fbc3e0` (RVA
   `0x3c3e0`) and `FUN_7ff7c8fbcc00` (RVA `0x3cc00`) on the world channel.
3. On both success and failure the transaction/GUID is removed via
   `FUN_7ff7c8fad950` and the object is released (`FUN_7ff7c8f82340`,
   `Source\ProxyTransaction.cpp` lines `0xfc`/`0x179`/`0x1b4`).
4. Timeout: `FUN_7ff7c8fae2b0` (RVA `0x2e2b0`) is the SearchTranTimer callback;
   `timer->+0x38` holds the `tid`. It re-reads the transaction, validates GUID and
   session, sends the same failure packet, and logs, all with level 0/1, file
   `Source\ProxyTransaction.cpp`:
   * line `0x192` (RVA `0x7da90`) `timer expired, invalid proxy tran info, tid:…,
     gameAccountid:…, pcdbid:…`
   * line `0x1a2` (`0x7dbd0`) `timer expired, failed to get worldchannel, …`
   * line `0x1a8` (`0x7dd10`) `timer expired, failed to send search item fail, …`
   * line `0x1b0` (`0x7de60`) `timer expired, send ok, …`
   Cleanup at line `0x1b4`.
5. Shutdown drain `FUN_7ff7c8fadc30` (RVA `0x2dc30`) walks every remaining
   transaction and, when it still has a session (`node->+4`), logs at level 1,
   line `0x10c` (RVA `0x7d960`):
   `[ProxyTranManager], Remain Tran tid:%I64d gameaccountid:…, Session:0x%.16I64X,
   send searchitemfail`, then sends the failure packet. Vector teardown lines
   `0x118`/`0x11b`.

---

## 7. TransactionJob: state machine, timer and reporter

Core file: `..\Shared\TransactionJob.cpp`, tag `[tranjob]`, log shape
`[tranjob],0x%016I64X, %d(%s), %d,<message>` where the three values are job id,
state number, state name (from the state table), and previous state.

* State transition engine `FUN_7ff7c8f83390` (RVA `0x3390`), called by every job:
  * valid target range is `1..99` (`param_2 - 1U < 99`); anything else logs
    `try to transit invalid state, to:%d` (line `0x11`, RVA `0x5fcd0`, level 0).
  * target must exist in the job's transition map (virtual `+0x20`); otherwise
    `try to transit unknown state, to:%d` (line `0x19`, RVA `0x5fda0`).
  * target lower than current (`job->+4`) is rejected as a rollback:
    `try to roll back state, from:%d(%s), to:%d(%s)` (line `0x1f`, RVA `0x5fe30`).
  * success: previous state stored at `job->+0x24`, new state at `job->+4`, log
    level 1 `transit, from:%d(%s), to:%d(%s)` (line `0x26`, RVA `0x5fed0`).
  * State `99` is the terminal/complete state; helpers `FUN_7ff7c8f83610`
    (`0x3610`) and `FUN_7ff7c8f836a0` (`0x36a0`) force `99` when a deliver fails.
* State names are wide strings held by the per-job state table (virtual lookup
  through `PTR_FUN_7ff7c8fe0b80`/`PTR_FUN_7ff7c8fdeb40`, RVA `0x60b80`/`0x5eb40`).
  Concrete names present in `.rdata` (RVA → name):
  `0x7dfe8 REGISTER_BID`, `0x7e5f0 REGISTER_PURCHASE`, `0x7e988 REGISTER_SALE`,
  `0x7eda0 RESERVE_BID`, `0x7f090 RESERVE_PURCHASE`, `0x7f0b8 RESERVE_SALE`,
  `0x6ca48 CANCEL_BID_RESERVATION`, `0x6cca0 CANCEL_PURCHASE_RESERVATION`,
  `0x6cd60 CANCEL_SALE_RESERVATION`, `0x6ce30 UPDATE_REGISTER_POST_RESULT`,
  `0x6ce68 REGISTER_POST`, `0x6ced8 UPDATE_REPORT_SUCCESS`, plus the
  job-specific `… ok / fail / timeout` messages emitted by each job source file.
* Job registry `FUN_7ff7c8f83a60` (`0x3a60`) creates the intrusive list at
  `manager+0x30` (0x30-byte nodes, sentinel `+0x28/+0x29 = 1`). Registration
  `FUN_7ff7c8f83b60` (`0x3b60`) assigns the job id from the id generator
  (`FUN_7ff7c8f852e0`) into `job+0x18`; null job logs
  `register transaction job fail; null parameter` (line `0xf5`, RVA `0x601b0`,
  tag `0x7ff7c8fdfd60`). Deregistration `FUN_7ff7c8f83c40` (`0x3c40`) logs
  `job deregistered, id:0x%016I64X` (line `0x118`, RVA `0x60240`). Lookup
  `FUN_7ff7c8f83d20` (`0x3d20`) searches by `job+3` (the id).
* Event delivery: `FUN_7ff7c8f83f10` (`0x3f10`, any state) and
  `FUN_7ff7c8f83fc0` (`0x3fc0`, expected state) invoke the job's virtual handler
  `+0x28`, force state 99 on failure, and deregister. Invalid parameters log
  `invalid parameter, job:%p, event:%p` (lines `0x145`/`0x151`, RVA `0x602a0`).
* Timer: `FUN_7ff7c8f83850` (`0x3850`) starts the reporter with
  `(manager, period_ms >= 1000)`: stores callback object at `manager+0x40`,
  interval `1000` at `+0x48`, deadline at `+0x50` computed from
  `GetTickCount - base(DAT_7ff7c90166f0+0x38) + period`, callback
  `FUN_7ff7c8f86d80` at `+0x58`, flag `+0x38=1`, and a timer added through
  `FUN_7ff7c8fcfa40`. Errors: `start reporter fail; invalid parameter` (line
  `0xad`, RVA `0x5ff60`) and `start reporter fail; add timer fail` (line `0xbd`,
  RVA `0x5ffd0`).
* Periodic reporter `FUN_7ff7c8f83930` (`0x3930`) checks the flag/pointers and
  logs `== CRASH == [tranjob], try to handle not stated reporter` (line `0xca`,
  RVA `0x60030`, tag `0x7ff7c8fdfd60`) when unstarted. Otherwise it logs level 3
  `remain job count, count:%d` (line `0xcf`, RVA `0x600b0`), re-arms the 1000 ms
  timer while `now - base < deadline` (failure: `start next reporter fail; add
  timer fail`, line `0xdc`, RVA `0x60140`), and when the deadline passes logs level
  1 `reporter finished` (line `0xd4`, RVA `0x60100`) and calls the callback with
  `1` (`0` on the add-failure path).
* Transaction log file support: `FUN_7ff7c8f840b0` (`0x40b0`) sets up the log
  (RVAs `0x60320`–`0x60580`: `cannot setup transaction log,already initialized`,
  `...invalid parameter`, `...make file name fail`, `...make directory fail`,
  `setup transaction log`), `FUN_7ff7c8f84580` (`0x4580`) writes entries
  (`write transaction log fail`, `... incomplete write,req:%d,written:%d`,
  RVAs `0x607d0`/`0x60820`), `FUN_7ff7c8f847d0` (`0x47d0`) rotates by
  `split-period` (`== CRASH == [tranjob],undefined split-period,split-period:%d`,
  RVA `0x60970`) and recreates files (RVAs `0x609f0`/`0x60a80`).

---

## 8. Condensed key-log index

| RVA | Log text (prefix trimmed) | File | Line | Level/tag |
|---|---|---|---|---|
| `0x72150` | `marketReader connect without channel` | `Source\MarketReaderChannel.cpp` | `0x26` | 0 / `[channel]` |
| `0x722e0` | `marketreaderd disconnected %d(%s:%d)` | helper `0xb690` | — | 1 |
| `0x72330` | `send, cmd:%d, marketreader-packet-version…agent-wid:%d` | `Source\MarketReaderChannel.cpp` | `0xb4` | 1 |
| `0x6f9c0` | `hello ok` | `Source\MarketReaderPacketHandler.cpp` | `0x21` | 1 |
| `0x6bf30` | `hello fail, reason:%d` | `Source\MarketReaderPacketHandler.cpp` | `0x3a` | 1 |
| `0x729d0` | `recv, cmd:%d, tid…search-item-count:%d` | `Source\MarketReaderPacketHandler.cpp` | `0xd8` | 1 |
| `0x72cc0` | `searchitemok send, gameaccountid:0x%.16I64Xcmd…` | same | `0xf5` | 1 |
| `0x6f310` | `marketDealer connect without channel` | `Source\MarketDealerChannel.cpp` | `0x3a` | 0 |
| `0x6f4a0` | `marketdealerd disconnected %d(%s:%d)` | helper `0xb690` | — | 1 |
| `0x6fd70` | `recv, … seller-pcdbid… sale-info-count:%d` | `Source\MarketDealerPacketHandler.cpp` | `0xc8` | 1 |
| `0x702f0` | `recv, … bidder-pcdbid… bid-info-count:%d` | same | `0x1a8` | 1 |
| `0x7ca80` | `== CRASH == … not authed session` | `Source\PostOfficePacketHandler.cpp` | `0x21`/`0x32` | 0 / tag `0x7ff7c8ffcb00` |
| `0x6bed0` | `enable service` | `Source\PostOfficePacketHandler.cpp` | `0x26` | 1 |
| `0x7cce0` | `[tranjob] … recv, service-tid… receipt-id…` | `Source\PostOfficePacketHandler.cpp` | `0x5b` | 1 |
| `0x7cf50` | `[tranjob] … reason:%d` | same | `0x7e` | 1 |
| `0x7c910` | `send, cmd:%d, postoffice-packet-version…` | `Source\PostOfficeChannel.cpp` | `0xbc` | 1 |
| `0x6b820` | `cache-gate disconnected %d(%s:%d)` | helper `0xb690` | — | 1 |
| `0x6bb60` | `connect without channel` | `Source\CacheGateChannel.cpp` | `0x94` | 0 |
| `0x6bf30` | `hello fail, reason:%d` | `Source\CacheGatePacketHandler.cpp` | `0x36` | 0 |
| `0x6bfa0`/`0x6c100` | decompose fail / recv, `r-cmd…e-tid` | same | `0x57`/`0x5b` | 0/1 |
| `0x6c250` | CRASH `wrong destination, r-cmd…e-tid` | same | `0x5e` | 0 / tag `0x7ff7c8febe80` |
| `0x6c3d0`/`0x6c440` | `handle start/end, e-cmd:%d` | same | `0x6d`/`0x6f` | 1 |
| `0x6c54e`/`0x6c660` | decompose fail / recv, `r-… reason:%d` | same | `0xe5`/`0xea` | 0/1 |
| `0x6c800`/`0x6c900` | `[tranjob] … r-hint…` / `relay fail unhandled, r-hint:%d` | same | `0xf4`/`0x114` | 1/0 |
| `0x6a680`/`0x6a770` | decompose fail / recv, `e-cmd,e-from,e-to,e-tid,reason,req-cmd` | `Source\CacheEconomyPacketHandler.cpp` | `0x3e`/`0x43` | 0/1 |
| `0x6b410`/`0x6b500` | decompose fail / recv, `e-… receipt-id` | same | `0x182`/`0x187` | 0/1 |
| `0x7d8e0` | `== CRASH == [proxy transaction manager], list already exists.` | `Source\ProxyTransaction.cpp` | `0x34`/`0xf1` | 0 / tag `0x7ff7c8ffd8a0` |
| `0x7d960` | `[ProxyTranManager], Remain Tran tid… send searchitemfail` | same | `0x10c` | 1 |
| `0x7da90`–`0x7de60` | `[SearchTranTimer], timer expired, …` (4 variants) | same | `0x192`,`0x1a2`,`0x1a8`,`0x1b0` | 0/1 |
| `0x5fcd0`/`0x5fda0`/`0x5fe30`/`0x5fed0` | invalid / unknown / roll back / transit state | `..\Shared\TransactionJob.cpp` | `0x11`/`0x19`/`0x1f`/`0x26` | 0/1, `[tranjob]` |
| `0x5ff60`/`0x5ffd0` | `start reporter fail; invalid parameter|add timer fail` | same | `0xad`/`0xbd` | 0 |
| `0x60030`/`0x600b0`/`0x60100`/`0x60140` | not stated reporter / remain job count / reporter finished / next reporter fail | same | `0xca`/`0xcf`/`0xd4`/`0xdc` | 0/3/1/0 |
| `0x601b0`/`0x60240`/`0x602a0` | null parameter / job deregistered / invalid parameter | same | `0xf5`/`0x118`/`0x145` | 0/1/0 |
