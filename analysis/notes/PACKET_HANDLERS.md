# MarketAgent packet handlers — wire formats, dispatch and log catalogue

Binary: `analysis/MarketAgent.unpacked.exe` (Blade&Soul Market Agent, build `marketagent-garena-0.0.210`),
image base `0x7ff7c8f80000`. **Every RVA below is `VA - 0x7ff7c8f80000`** and is the same number
as the `sub_XXXXXX` label used by Ghidra in `analysis/decomp/*.c`. Only read-only static analysis
was performed; `D:\service` was not touched.

Sources: `analysis/decomp/MarketServicePacketHandler.cpp.c`,
`MarketSearchServicePacketHandler.cpp.c`, `MarketAgentPacketHandler.cpp.c`, `ProxyChannel.cpp.c`,
`WorldChannel.cpp.c`, plus the supporting `MarketReader*/MarketDealer*/PostOffice*/ProxyTransaction*`
decompilations and `analysis/app_strings.txt`.

---

## 0. Conventions used in this report

### 0.1 Packet format characters

Verified against `MarketAgent/src/BloodLib/PacketFormat.{h,cpp}` (byte-exact reconstruction of
the original `PacketBuffer.cpp` engine). All fields are little-endian. `Compose`/`Decompose`
start *after* the leading 2-byte command (`h`), which the transport skips
(`Packet.cpp.c:372`, `FUN_7ff7c8fcbd10(start+1, size-2, fmt, …)`).

| char | width | meaning |
|---|---|---|
| `c`, `Q` | 1 | unsigned byte |
| `h`, `E`, `U`, `C`, `u` | 2 | unsigned short. `C` is emitted by `PacketUtil::BeginRepeat` = repeat count; `E` is the error/reason slot appended to reply formats |
| `i`, `d`, `f` | 4 | u32 / float |
| `q` | 8 | u64 |
| `o` | 16 | raw 128-bit value (GUID / `game-account-id`) |
| `s` | variable | `u16` count + UTF-16LE chars |
| `b`, `K` | variable | `u16` count + raw bytes |
| `P` | variable | `u8` type, `u16` id, `u16` count, data |
| `;` | 0 | end-of-repeat marker; terminates a block started by `C` |

When the decompiler shows `FUN_7ff7c8fc0580(pkt,"…",a,b)` (`Packet.cpp.c:355`, decompose) or
`FUN_7ff7c8fc8060(session,"…",a,b)` (`Session.cpp.c:979` → `FUN_7ff7c8fc80f0`, compose-and-send),
the `a,b,…` are MSVC x64 varargs: each occupies one 8-byte slot, `q` is passed as 64-bit,
`i/h/c/E` as `int`, `o` as a pointer to 16 bytes, `s` as `(wchar_t*, cap)` on decompose.

### 0.2 Log levels

`Log.h` name table: `0=(error)`, `1=(debug)`, `2=(trace)`, `3=(notice)`.
Every log call is `FUN_7ff7c8fc3dd0(level, L"Source\\<file>.cpp", line, L"[<tag>], …", …)`.
The tag is embedded in the message format (`[world]`, `[proxy]`, `[channel]`, `[tranjob]`).

### 0.3 Global objects used below

| RVA (data) | content |
|---|---|
| `DAT_7ff7c90166d0` | `MarketAgent` singleton (config at `+0x28,+0x40,+0x48,+0x732`, world-channel manager `+0x740`, marketdealer `+0x810`, marketreader `+0x820`, proxy auth manager `+0x828`, proxy transaction manager `+0x830`) |
| `DAT_7ff7c9016700` | packet-pump (used for per-command trace at `+0xd8` in all channels) |
| `DAT_7ff7c9016568` | per-thread scratch allocator (job/storage allocation) |
| RVA `0x94528`, step `0x18` | world-port handler descriptor table: 21 entries, handler at `+8`, `0` terminator at `0x94718` |
| RVA `0x951f8` / `0x95220` | manage-port handler entries for `FUN_7ff7c8f92bc0` |
| RVA `0x95488` | proxy-service hello entry (`FUN_7ff7c8fa23d0`, cmd 3) |
| RVA `0x94988` | market-search request entry (`FUN_7ff7c8fa27a0`, cmd 13) |

---

## 1. `MarketServicePacketHandler` — the world-facing port (client/world → agent)

21 handlers, registered in order in the world-port table at RVA `0x94528`.
Common preconditions for every handler except cmd 1 and cmd 52/61:

* session must exist and be *not* yet authenticated: `session != 0 && *(char*)(session+0xd0) == 0`;
  otherwise error log `[world], not authed session` / `already authed session`.
* `config->service_mode (singleton+0x48) == 2` ⇒ reject with
  `[world], handle fail, not allowed, service-mode:%d, cmd:%d` (error).
  Commands 52 and 61 instead reject when the mode **is** 1 (proxy mode).
* `config+0x732` is the "market service available" flag; if zero, the handler immediately
  replies with the error form and logs `service not available`.
* On any early/immediate failure the reply is composed with `FUN_7ff7c8fc8060(session, fmt, cmd, …)`.
  `E` in a reply format is a 2-byte reason field; the first field of every reply is the reply command.
* Pattern: **request cmd N (N=4,7,10,13,…,61) → final reply cmd N+2**, with an intermediate
  "accepted" reply `N+1` on the job path. Immediate rejections use the final reply command with
  an `E`/reason field.

### 1.1 Complete command table

RVA in the first column is the handler function; "fmt" is the exact decompile format string.
Field names are taken from the handler's own log format strings; fields marked `?` are only
identifiable by position/width (decompiler collapses varargs into 8-byte slots).

| cmd (dec) | RVA | decompose format → fields | action / peer | immediate reply |
|---|---|---|---|---|
| **1** | `0x236a0` | `"hhhhih"` = cmd, marketServicePacketVer, economyCommonPacketVer, wid, ip(`i`, IPv4), port(`h`) | no peer; see §2 | `"hh"` (3,reason) or `"h"` (2) |
| **4** | `0x23d90` | `"hqqQQqc"` = cmd, game-tid, wid, pawn-id, pawn-service-id, pawn-owner-pcdbid, pawn-owner-wid | direct relay to **marketdealer** via `FUN_7ff7c8f96d30(mdChannel, game-tid, wid, …)`; marketdealer side sends cmd `0xd`, fmt `"hqQhqossqii"` (`MarketDealerChannel.cpp.c:372`, RVA `0x13ca0`) | `"hqqQQqcE"`, cmd **6**, game-tid + error |
| **7** | `0x241B0` | `"hqq"` = cmd, game-tid, wid/pcdbid | **stub**: always falls through to "invalid parameter", no peer | `"hqqE"`, cmd **9** |
| **10** (`0xa`) | `0x24530` | first block `"hqqCq;"` (`C`=list count), then `count × q` repeated blocks (8 bytes each) = game-tid, wid, bidder-pcdbid, bidder list | direct relay to **marketdealer** via `FUN_7ff7c8f97290` (retrieve bid-rank status); `BeginRepeat` at `PacketUtil.cpp:241/248` asserts are reachable | `"hqqE"`, cmd **0xc** |
| **13** (`0xd`) | `0x24B50` | `"hqQhqossqii"` = cmd, game-tid, sale-type(`Q`,1B), seller-wid(`h`,2B), seller-pcdbid, seller-account(`o`,16B), seller-world-name(`s`), seller-name(`s`), sale-price, concurrent-sale-count-bonus, accumulated-sale-count-bonus | spawns **ReserveSaleJob**, id `0xa000001` (pool `0x7ff7c9016fe0`, ctor `FUN_7ff7c8fb44f0` RVA `0x344f0`) → **marketdealer**; job later sends replies to world | `"hqE"`, cmd **0xf**, game-tid |
| **16** (`0x10`) | `0x25340` | `"hqqq"` = cmd, game-tid, sale-id, seller-pcdbid | **CancelSaleReservationJob** `0xa000002` (pool `0x6b10`, ctor `FUN_7ff7c8f8e830` RVA `0xe830`) → marketdealer | `"hqE"`, cmd **0x12** |
| **19** (`0x13`) | `0x257D0` | header `"hiqqqqiQcccQqihiiccs"` (`i`=?, q=game-tid, q=sale-id, q=seller-pcdbid, q=pawn-id, i=sale-duration, …), plus repeated item block decomposed with `FUN_7ff7c8fc1320(pkt,0xd,…)` (`sale-item-list of registersalereq`) | **RegisterSaleJob** `0xa000003` (pool `0x6dd0`, ctor `FUN_7ff7c8fb14f0` RVA `0x314f0`) → marketdealer | `"hqE"`, cmd **0x15** |
| **22** (`0x16`) | `0x25D30` | `"hqqqq"` = cmd, game-tid, sale-id, seller-pcdbid, new-sale-price | **UpdateSalePriceJob** `0xa000004` (pool `0x7140`, ctor `FUN_7ff7c8fb62e0` RVA `0x362e0`) → marketdealer | `"hqE"`, cmd **0x18** |
| **25** (`0x19`) | `0x26180` | `"hqqq"` = cmd, game-tid, sale-id, seller-pcdbid | **AbandonSaleJob** `0xa000005` (pool `0x6900`, ctor `FUN_7ff7c8f87f60` RVA `0x7f60`) → marketdealer | `"hqE"`, cmd **0x1b** |
| **28** (`0x1c`) | `0x26590` | `"hqqhqossq"` = cmd, game-tid, sale-id, bidder-wid, bidder-pcdbid, bidder-account(`o`), bidder-world-name(`s`), bidder-name(`s`), bidder-price | **ReserveBidJob** `0xa000006` (pool `0x6e80`, ctor `FUN_7ff7c8fb2690`) → marketdealer | `"hqE"`, cmd **0x1e** |
| **31** (`0x1f`) | `0x26CC0` | `"hqqqq"` = cmd, game-tid, sale-id, bid-id, bidder-pcid | **CancelBidReservationJob** `0xa000007` (pool `0x69b0`, ctor `FUN_7ff7c8f8c9d0`) → marketdealer | `"hqE"`, cmd **0x21** |
| **34** (`0x22`) | `0x27110` | `"hqqqqq"` = cmd, game-tid, sale-id, bid-id, bidder-pcid, pawn-id | **RegisterBidJob** `0xa000008` (pool `0x6c70`, ctor `FUN_7ff7c8faf6f0`) → marketdealer | `"hqE"`, cmd **0x24** |
| **37** (`0x25`) | `0x27590` | `"hqqqqqq"` = cmd, game-tid, sale-id, bid-id, bidder-pcid, max-dealing-price, extra-bid-price | **UpdateBidPriceJob** `0xa000009` (pool `0x7090`, ctor `FUN_7ff7c8fb53f0`) → marketdealer | `"hqE"`, cmd **0x27** |
| **40** (`0x28`) | `0x27A40` | `"hqqqq"` = cmd, game-tid, sale-id, bid-id, bidder-pcid | **AbandonBidJob** `0xa00000a` (pool `0x6850`, ctor `FUN_7ff7c8f87100` RVA `0x7100`) → marketdealer | `"hqE"`, cmd **0x2a** |
| **43** (`0x2b`) | `0x27E90` | `"hqqhqossq"` = cmd, game-tid, sale-id, purchaser-wid, purchaser-pcdbid, purchaser-account(`o`), 2 strings, price | **ReservePurchaseJob** `0xa00000b` (pool `0x6f30`, ctor `FUN_7ff7c8fb35b0`) → marketdealer | `"hqE"`, cmd **0x2d** |
| **46** (`0x2e`) | `0x28490` | `"hqqqq"` = cmd, game-tid, sale-id, purchase-id, purchaser-pcdbid | **CancelPurchaseReservationJob** `0xa00000c` (pool `0x6a60`, ctor `FUN_7ff7c8f8d900`) → marketdealer | `"hqE"`, cmd **0x30** |
| **49** (`0x31`) | `0x28890` | `"hqqqqq"` = cmd, game-tid, sale-id, purchase-id, purchaser-pcdbid, pawn-id | **RegisterPurchaseJob** `0xa00000d` (pool `0x6d20`, ctor `FUN_7ff7c8fb05f0`) → marketdealer | `"hqE"`, cmd **0x33** |
| **52** (`0x34`) | `0x28CB0` | `"hoqQQQQiqqq"` = cmd, game-account-id(`o`), searcher-pcid, search-type, order-type, price-type, sale-type, data-id, sale-price, unit-price, index-id | **proxy search**: auth + transaction manager, then **marketreader** search request cmd **4** fmt `"hqhqQQQQiqqq"` (`MarketReaderChannel.cpp.c:359`, RVA `0x20870`); no job object | `"hoqE"`, cmd **0x36** (reasons 1/2/3…) |
| **55** (`0x37`) | `0x29F00` | `"hqq"` = cmd, game-tid, wid, pcdbid | **stub** (always "invalid parameter"), no peer | `"hqqE"`, cmd **0x39** |
| **58** (`0x3a`) | `0x2A260` | `"hqqCQqq;"` = cmd, game-tid, wid, pcdbid, `C` count, then `count × 0x18`-byte repeat blocks (`Qqq` + 0x0c bytes of flags); repeat reader at `PacketUtil.cpp:241/248` | direct relay to **marketdealer** via `FUN_7ff7c8f978e0` (cancel reservation list) | `"hqqE"`, cmd **0x3c** |
| **61** (`0x3d`) | `0x2A8C0` | `"hqi"` = cmd, game-tid, wid, item-data-id | direct relay to **marketreader** via `FUN_7ff7c8fa0b00` (retrieve instant-sale lowest price) | `"hqiE"`, cmd **0x3f** |

`Q` in the job-path formats is a 1-byte field (see §0.1) despite the misleading capital letter;
the `q`/`Q` pairs in `"hqQhqossqii"` are therefore 8-byte then 1-byte values.

### 1.2 Job-path mechanics (cmds 13…49)

All thirteen job handlers are identical in shape (RVA `0x24b50` … `0x28890`):

1. decompose with `FUN_7ff7c8fc0580(pkt, fmt, …)`; failure ⇒ log `decompose packet fail` (error).
2. check `config+0x732`; zero ⇒ reply `<cmd+2>` with `"hqE"` and log `service not available`.
3. get a job object from the per-type `CObjectPool` (`FUN_7ff7c8f81b30(pool, "Source\\MarketServicePacketHandler.cpp", line)`),
   run its constructor, and add it to the global transaction-job manager at `singleton+0x820` via
   `FUN_7ff7c8f83b60` / `FUN_7ff7c8f83f10`. Failure ⇒ log `spawn job fail` and reply `"hqE"`.
4. Under `LOCK()`, increment the refcount at `job+0x28`; log the job trace
   `0x%016I64X,%d,%d,%d,game-tid=0x%016I64X` via `FUN_7ff7c8f843b0` (RVA `0x43b0`),
   then emit `[tranjob],…,spawn, cmd:…` (debug).
5. The job itself (e.g. `RegisterSaleJob.cpp.c`) sends the corresponding request to
   **marketdealer** (e.g. cmd `0xd` for RegisterSale) and later sends two packets back to the
   stored **world session**: an intermediate `"h<q…>"` (cmd N+1) and the final `"…E"` (cmd N+2).

Job id constants found in the job objects, useful to correlate with the marketdealer replies:
`0xa000001` ReserveSale, `2` CancelSaleReservation, `3` RegisterSale, `4` UpdateSalePrice,
`5` AbandonSale, `6` ReserveBid, `7` CancelBidReservation, `8` RegisterBid,
`9` UpdateBidPrice, `a` AbandonBid, `b` ReservePurchase, `c` CancelPurchaseReservation,
`d` RegisterPurchase.

### 1.3 WorldChannel reply senders (cmd → format → RVA)

These are the functions a job calls to produce the on-wire reply (all obtain the world session
through the channel vtable `+0x30`, verify state `session[10]==5` and `session[8]+8 != -1`,
compose with `FUN_7ff7c8fc0150`, send with `FUN_7ff7c8fc84e0`):

| reply cmd | format | RVA (`sub_…`) | reply cmd | format | RVA |
|---|---|---|---|---|---|
| `0x6` | `hqqQQqcE` | `0x3b100` | `0x17` | `hq` | `0x37df0` |
| `0x9` | `hqqE` | `0x3bb20` | `0x18` | `hqE` | `0x38010` |
| `0xc` | `hqqE` | `0x3c150` | `0x1a` | `hq` | `0x38250` |
| `0xe` | `hqq` | `0x370c0` | `0x1b` | `hqE` | `0x38470` |
| `0xf` | `hqE` | `0x372f0` | `0x1d` | `hqq` | `0x386b0` |
| `0x11` | `hq` | `0x37530` | `0x1e` | `hqE` | `0x388e0` |
| `0x12` | `hqE` | `0x37750` | `0x20` | `hq` | `0x38b20` |
| `0x14` | `hq` | `0x37990` | `0x21` | `hqE` | `0x38d40` |
| `0x15` | `hqE` | `0x37bb0` | `0x23` | `hq` | `0x38f80` |
| `0x24` | `hqE` | `0x391a0` | `0x32` | `hq` | `0x3a570` |
| `0x26` | `hq` | `0x393e0` | `0x33` | `hqE` | `0x3a790` |
| `0x27` | `hqE` | `0x39600` | `0x36` | `hoqE` | `0x3cc00` |
| `0x29` | `hq` | `0x39840` | `0x39` | `hqqE` | `0x3d4d0` |
| `0x2a` | `hqE` | `0x39a60` | `0x3b` | `hqq` | `0x3d740` |
| `0x2c` | `hqq` | `0x39ca0` | `0x3c` | `hqqE` | `0x3d9a0` |
| `0x2d` | `hqE` | `0x39ed0` | `0x3e` | `hqiq` | `0x3dc10` |
| `0x2f` | `hq` | `0x3a110` | `0x3f` | `hqiE` | `0x3de20` |
| `0x30` | `hqE` | `0x3a330` | | | |

---

## 2. Hello packet (cmd 1) in detail — `sub_236A0`, RVA `0x236a0`

**Decompose** (`Packet.cpp.c:355`): `FUN_7ff7c8fc0580(pkt, "hhhhih", …)`. The disassembly
(`analysis_disasm.txt:32753+`) shows the exact stack slots:

| # | field | type | value / check |
|---|---|---|---|
| 1 | `cmd` | `h` | must be **1** (handler table index) |
| 2 | `marketServicePacketVer` | `h` | must be **20** (`0x14`) |
| 3 | `economyCommonPacketVer` | `h` | must be **10** (`0xa`) |
| 4 | `wid` | `h` | world id; passed to `FUN_7ff7c8fbf100(worldChannelManager, wid)` (RVA `0x3f100`) to find the configured `CWorldChannel` |
| 5 | `ip` | `i` (u32, IPv4) | rendered as dotted string by `FUN_7ff7c8fca160` (RVA `0x4a160`) |
| 6 | `port` | `h` | compared with configured channel port |

**Validation, in order** (each failure first composes a reply, then logs):

1. session already authed ⇒ `already authed session` (error, line 61), no reply.
2. `marketServicePacketVer != 20` ⇒ reply `"hh"` with **(3,5)**; log
   `[world], hello fail; market-service packet version mismatch` (error, line 0x49=73).
3. `economyCommonPacketVer != 10` ⇒ reply `"hh"` **(3,5)**; log
   `...economy-common packet version mismatch` (error, line 0x4f=79).
4. no configured channel for `wid` ⇒ reply `"hh"` **(3,6)**; log
   `...not capable world` (error, line 0x56=86).
5. `ip` != configured `channel+0x2c` ⇒ reply `"hh"` **(3,8)**; log
   `...ip mismatch, require:%s` (error, line 0x5e=94). The required IP is converted with
   `FUN_7ff7c8fca160` and copied into a 64-wide wide buffer with `wcscpy_s`.
6. `port` != configured `channel+0x30` (`short`) ⇒ reply `"hh"` **(3,9)**; log
   `...port mismatch, require:%d` (error, line 0x65=101).
7. an existing session is attached to that channel ⇒ error log
   `...session already exists, old/new …` (line 0x6c=108); a replacement `WorldChannel` object is
   allocated (`0x38` bytes, vtable `PTR_FUN_7ff7c8ffc840`), installed with `FUN_7ff7c8fbf1b0`
   (RVA `0x3f1b0`); failure ⇒ **`== CRASH == [world], replace world channel fail`** (error,
   line 0x72=114) and `FUN_7ff7c8fc3160` crash dump. Otherwise old session is closed
   (`FUN_7ff7c8fcb210`), debug log `close old session` (line 0x77=119), and reply `"hh"` **(3,7)**.
8. success: `channel->BindSession(session)` (`vtable+0x20`, RVA call `23cda`/`23ce4`), reply
   **`"h"` with value 2** (command 2 = hello-ok), notice log
   `[world], hello success, wid:%d, ip:%s, port:%d` (level 3, line 0x84=132), and the channel
   refcount is released at `MarketServicePacketHandler.cpp:0x86=134`.

So the reply protocol is: **cmd 2 with no payload = success**; **cmd 3 (`"hh"`) with reason
5/6/7/8/9 = failure** (5 version, 6 no such world, 7 session replaced, 8 IP, 9 port).

---

## 3. `MarketSearchServicePacketHandler` — proxy-port client → agent

Two handlers; registered at RVA `0x95488` (hello) and `0x94988` (item search) respectively.
The proxy port is only opened when config byte `singleton+0x40 == 1`
(`MarketAgent.cpp.c:803`, log `[agent], init marketreader channel ok` at line 0x20a;
`[proxy], proxy session handler initialized` at `ProxyChannel.cpp:0x23`).

### 3.1 cmd 3 — proxy/service hello, `sub_223D0`, RVA `0x223d0`

* **Decompose** `"hhq"` (RVA `0x40580`):
  - `h` = cmd (3, initialized to 1 then overwritten by the wire field),
  - `h` = `proxy-service-version`, must be **1**,
  - `q` = `service-id`, must be non-zero.
* Invalid (version==0 or service-id==0) ⇒ log `[proxy], invalid parameter, cmd:%d` (error,
  line 0x61=97), reply `"hh"` **(3,2)**. Decompose failure ⇒ log `decompose fail` (error,
  line 0x5b=91), reply `"hh"` **(3,2)**. Version != 1 ⇒ log
  `mismatch proxyservice-packet-version, recv:%d, req:%d` (error, line 0x66=102), reply
  `"hh"` **(3,3)**.
* Success path: log `[proxy], recv, cmd:%d, proxy-service-version:%d, service-id:0x…`
  (debug, line 0x6b=107), then compose a hello-ack packet with format
  **`"hqhChc;"`** (length 7): `h`=cmd **3**, `q`=service-id, `h`=version 1, `C`=count **14**,
  then 14 repetitions of `h,c` pairs read from the constant table at RVA `0x94920`
  (loop `FUN_7ff7c8fc0210(..., 2, i)`, `i = 0…13`; `FUN_7ff7c8fc0090`/`FUN_7ff7c8fc0870`
  manage the block buffer). Compose failure of the header ⇒ log `packet compose fail` (error,
  line 0x72=114) and reply `"hh"` **(3,1)**; failure in the repeat ⇒ log
  `repeat packet compose fail` (error, line 0x7b=123) and reply `"hh"` **(3,1)**. Success ⇒
  send the composed packet via `FUN_7ff7c8fc84e0(session, &packet)` and notice log
  `[proxy], send ok, cmd:%d, service-id:0x%.16I64X, marketsearchservice-packet-version:%d`
  (level 3, line 0x85=133).

### 3.2 cmd 13 (`0xd`) — search-item request, `sub_227A0`, RVA `0x227a0`

* **Decompose** `"hoqiQQQQiiiq"` (RVA `0x40580`):
  `h`=cmd 13, `o`=game-account-id(16B), `q`=searcher-pcid, `i`=search-type,
  `Q`=order-type, `Q`=price-type, `Q`=sale-type, `Q`=data-id,
  `i`=sale-price, `i`=unit-price, `i`=?, `q`=index-id.
  (Field names/order from the log format at `MarketSearchServicePacketHandler.cpp:0xb8`.)
* Invalid session ⇒ log `[proxy], invalid session` (error, line 0x8e=142).
  Decompose failure ⇒ reply `"hoqE"` cmd 13 with the game-account-id, log
  `packet decompose fail, unknown error` (error, line 0xad=173).
  `(account==0) || (searcher-pcid==0) || (index-id==0)` ⇒ same reply, log
  `invalid parameter` (error, line 0xb4=180).
* If `config+0x732 == 0` ⇒ same reply, log `service not available` (error, line 0xbd=189).
* Otherwise:
  1. `FUN_7ff7c8fad650(authMgr, game-account-id)` (RVA `0x2d650`) looks for an existing
     proxy transaction for this account; a hit ⇒ immediate `"hoqE"` reply and level-0 log
     `[proxy], send ok, cmd:%d, fail-reason:%d` (line 0xf7=247).
  2. `ProxyAuthInfo` (0x10 bytes) allocated from the scratch allocator
     (`MarketSearchServicePacketHandler.cpp:0xe0`); `FUN_7ff7c8fad560` (RVA `0x2d560`)
     inserts it into the auth manager. Failure ⇒ reply `"hoqE"`, log
     `failed to add ProxyAuthManager` (error, line 0xee=238).
     Allocation failure ⇒ log `failed to allocate ProxyAuthInfo` (error, line 0xe5=229).
  3. `ProxyTran` (0x38 bytes) allocated at line 0x104 (260); fields `[3]=account.lo`,
     `[4]=account.hi`, `[5]=searcher-pcid/wid`, `[6]=session pointer`
     (`ProxyTransaction.h:0x57`); inserted into the transaction manager with
     `FUN_7ff7c8fadfd0` (RVA `0x2dfd0`) which **allocates the job-id / tid** (§4.2).
     Failure ⇒ log `failed to allocate ProxyTran` (error, line 0xcc=204) or
     `failed to add transaction manager` (error, line 0xd9=217); reply `"hoqE"`.
  4. `FUN_7ff7c8fad760(authMgr, account, tid)` (RVA `0x2d760`) stores the tid in the auth
     entry; failure ⇒ rollback (`FUN_7ff7c8fae1b0`), log `failed to update ProxyAuthManager`
     (error, line 0x106=262), reply `"hoqE"`.
  5. `FUN_7ff7c8f856a0(singleton)` (RVA `0x856a0`) returns the **marketreader** channel;
     `FUN_7ff7c8fa0870(channel, &tid)` sends cmd **4** with fmt **`"hqhqQQQQiqqq"`**
     (`MarketReaderChannel.cpp.c:359`, RVA `0x20870`; log `send, cmd:%d` debug at
     `MarketReaderChannel.cpp:0xdc`). Failure ⇒ level-1 log
     `send fail, to:marketreader, search item req` (line 0x10a=266),
     auth entry deleted with `FUN_7ff7c8fad950`, transaction released, reply `"hoqE"`.
     No channel ⇒ level-1 log `get marketreader fail` (line 0xff=255), reply `"hoqE"`.
  6. Success ⇒ **no immediate reply**; returns 1. The eventual reply arrives from marketreader
     (cmd 12, see §4.4) and is forwarded to this proxy session (§4.5).

Immediate error reply format: **`"hoqE"` with cmd 13** — `h`=13, `o`=game-account-id,
`q`=searcher-pcid, `E`=reason (u16). This is also what `ProxyChannel::SendSearchItemFail`
produces (§4.5).

---

## 4. `ProxyChannel` — request/reply plumbing

### 4.1 Dispatch — `sub_2C3D0`, RVA `0x2c3d0`

`FUN_7ff7c8fac3d0(channel, session, packet)`:

* obtains the bound world/proxy session and takes a reference (`Session.cpp:0x407`);
* reads `cmd = *(short*)(packet+2)`;
* **cmd < 0xb**: looks up `handlers = *(void***)(channel+8)`; null/out-of-range ⇒ error
  `[channel], …, handle fail, no such proxy service cmd, cmd:%d` (error,
  `ProxyChannel.cpp:0x5e`=94). Otherwise debug `handle start, cmd:%d` (line 0x62=98),
  indirect call `handlers[cmd](session,packet)`, debug `handle end, cmd:%d` (line 100).
* **0xb ≤ cmd ≤ 0xe**: looks up `handlers = *(void***)(channel+0x10)` and an enable bitmap at
  `channel+0x18`; out-of-range/null ⇒ error
  `handle fail, no such market search cmd, cmd:%d` (error, line 0x48=72). Otherwise calls the
  packet-pump helper `FUN_7ff7c8f83160(pump, session, packet, cmd, table, flags)`
  (`ThreadFreePacketPump.cpp.c:626`, sub_0x3160); that helper checks the per-command flag byte
  and calls either `FUN_7ff7c8f82a20` (normal) or `FUN_7ff7c8f82c60` (fragmented) handler.
  **Only cmd 3 (proxy hello) and cmd 13 (search request) have non-null entries**, per the
  data at RVA `0x95488` and `0x94988`; other commands in these ranges fall through to the
  "no such cmd" errors.
* releases the session reference (`Session.cpp:0x40f`).

Lifecycle logs: `accept` (notice, line 0x29=41), `connect, invalid call` **error + crash dump**
(line 0x2f=47), `close` (notice, line 0x35=53). The init log is emitted from
`MarketAgent.cpp.c:0x20e` with file `Source\ProxyChannel.cpp`, line `0x23`.

### 4.2 Job-id (tid) allocation — `FUN_7ff7c8fadfd0`, RVA `0x2dfd0` (`Packet.cpp.c:3`)

```
LOCK();  tid = ++*(longlong*)(mgr+8);  UNLOCK();
bucket = tid % *(int*)(mgr+0x20);                // hash by transaction count
insert(object = mgr+0x10 + bucket*0x20, key={tid, ptr}, value=ProxyTran*);
return tid;                                     // 0 = failure
```

So the **job-id is a process-wide monotonically increasing 64-bit counter** (reset only at
process start / manager re-init), bucketed by modulo the configured table size. Lookups by tid are
`FUN_7ff7c8fae0c0` (RVA `0x2e0c0`, same bucket math) — used on the marketreader reply path.
The transaction object stores the originating game-account-id at `+0x18/+0x20`, the wid/pcid at
`+0x28`, the world session pointer at `+0x30`, and an auth-manager back-pointer at `+0x38`.
Timeout cleanup is `FUN_7ff7c8fae2b0` (`ProxyTransaction.cpp.c:218`, RVA `0x2e2b0`): logs
`[SearchTranTimer], timer expired…` (error line 0x192 / 0x1a2 / 0x1a8 / 0x1b0), then either
`FUN_7ff7c8facd10` (proxy mode) or `FUN_7ff7c8fbc3e0` (world mode), then deletes the transaction.

### 4.3 Client request → peers

* **world port (cmd 4/10/58 → marketdealer, cmd 61/52 → marketreader, cmds 13…49 → marketdealer
  via a transaction job)** — see §1.
* **proxy port (cmd 13 → marketreader)** — see §3.2. There is no `marketdealer`, `postoffice`
  or `cachegate` hop for proxy search requests.
* The other three peers are reached from *their own* handler tables, not from `ProxyChannel`:
  - **marketdealer**: `MarketDealerChannel::Send*` functions, e.g. RVA `0x13ca0` cmd `0xd`
    fmt `"hqQhqossqii"`; job replies arrive through `MarketDealerPacketHandler.cpp.c`.
  - **postoffice**: `PostOfficePacketHandler.cpp.c` — `hqq` (service-tid, receipt-id, event
    `0x1000001`, RVA `0x2bda0`) and `hqqE` (`0x1000002`, RVA `0x2c010`) look up a job by
    service-tid via `FUN_7ff7c8f83d20`; `MarketAgentPacketHandler` cmd 21 spawns the
    `CompleteAuctionJob` that sends delivery work there (§5).
  - **cachegate**: `CacheGatePacketHandler.cpp.c` (`"hE"` decompose, RVA `0x2e690`) and
    `CacheGateChannel.cpp.c` (`"hhhqhq"` cmd 4, `"hhhqhqqcq"` cmd `0x40a`); not driven by
    `ProxyChannel`.

### 4.4 marketreader reply → transaction → client

`MarketReaderPacketHandler.cpp.c` `FUN_7ff7c8fa0fb0` (RVA `0x20fb0`):

1. decompose outer packet with format
   **`"hiqhQiqqqQiqqqCqQhsqqqqQqiQiis;"`** (cmd `0xc` = 12); log
   `decompose packet fail, cmd:%d, tid:0x…` (error, line 0x7f=127).
2. first `q` is the **tid**; `FUN_7ff7c8fae0c0(transactionManager, tid)` (RVA `0x2e0c0`) looks
   up the `ProxyTran`. Failure ⇒ log `get proxyTran fail` (error, line 0x89=137).
3. from the transaction: `[3]/[4]`=game-account-id, `[5]`=wid/pcid, `[6]`=original proxy session.
   Any zero ⇒ log `invalid parameter, ack to proxy fail` (error, line 0x95=149).
4. the repeated item block is decomposed with `FUN_7ff7c8fc1320(pkt,0xf,…)` into
   `count × 0x898`-byte records (inner cmd `0xf` = 15) at line 0xa0; failure ⇒ send an
   immediate search-fail to the client (§4.5) and log `decompose fail packet body` (line 0xb8).
5. log `[channel], …, recv, cmd:%d, tid…` (debug, line 0xd8=216).
6. if `config+0x40 == 1` (proxy mode) call
   `FUN_7ff7c8fac5c0(proxySession, &account, wid, &s1, &s2, items, count)`; success ⇒ level-1
   `[channel] … searchitemok send` (line 0xf5=245), failure ⇒ `send searchitemok fail`
   (error, line 0xde=222). Otherwise call the world-channel equivalent `FUN_7ff7c8fbc3e0`
   (RVA `0x3c3e0`); failure ⇒ `failed to get channel world` (line 0xe7=231) or
   `send searchitemok fail` (line 0xed=237).
7. delete the account from the auth manager (`FUN_7ff7c8fad950`), release the transaction
   (line 0xfc) and free the item array (line 0x102).

### 4.5 Reply packets written to the client by `ProxyChannel`

**`SendSearchItemOk` — `FUN_7ff7c8fac5c0`, RVA `0x2c5c0`** (only when `session+0x50 == 5`
and `*(session+0x40)+8 != -1`, else `send fail, cmd:%d` error, line 0x73=115):

format **`"hioqiiiqiiiqCqQQhsiiiiQqiiib;"`**, header initialized with `FUN_7ff7c8f81040`
(RVA `0x1040`) passing the value `2`. Field layout in order:

`h`=cmd **12** (`0xc`), `i`=2 (header constant), `o`=game-account-id(16B),
`q`=tid/job-id, `i`,`i`,`i`=search/order/price selectors, `q`=searcher-pcid,
`i`,`i`,`i`=sale/data/index selectors, `q`,`Q`,`Q`=price fields, `h`,`s`=wid/name,
`i`,`i`,`i`,`i`=flags, `Q`,`q`,`i`,`i`=extra fields, `C`=item count,
then `count ×` `{q,pcdbid; …}` records assembled per item with `FUN_7ff7c8f93440`
(RVA `0x93440`, a thin wrapper over `FUN_7ff7c8fc0310`), and finally `b` (counted byte blob)
+ `;` (block end). The record body is appended from a 0x898-byte per-item structure
(`param_6 + i*0x898`, fields read at offsets `+0x2,+1,+0,+4,+0x23,+0x27,+0x2b,+0x2f,+0x33,+0x37,+0x3b,+0x3f,+0x41,+0x43,+0x86a`).
`FUN_7ff7c8fc0090`/`FUN_7ff7c8fc0870` grow the block buffer when fewer than 2/8/0x44/0x804
bytes remain. Logs: success level-1 `send ok, cmd:%d, game-account-id:…` (line 0xd8=216),
compose failure error `send fail, compose fail, cmd:%d` (line 0xde=222).

**`SendSearchItemFail` — `FUN_7ff7c8facd10`, RVA `0x2cd10`**:

format **`"hoqE"`** with cmd **13** (`0xd`): `h`=13, `o`=game-account-id, `q`=pcdbid,
`E`=reason. Header written with `FUN_7ff7c8fc0150(pkt,"hoqE",0xd,&account)`.
Logs: success level-1 `send ok, cmd:%d, …, pcdbid:0x…, reason:%d` (line 0xf5=245),
compose failure error (line 0xf0=240), invalid session error (line 0xe6=230, "send fail,
invalid session"). This same function is used by the search-transaction timeout
(`ProxyTransaction.cpp.c:258`) and by the marketreader reply error paths
(`MarketReaderPacketHandler.cpp.c:232,391`).

---

## 5. `MarketAgentPacketHandler` — manage/internal port

Only one command handler: **`FUN_7ff7c8f92bc0`, RVA `0x12bc0`**, registered twice
(entries at RVA `0x951f8` and `0x95220`). This is the handler reachable on the internal
management/marketreader-channel listener: `MarketAgent.cpp.c:769` opens listener type **5** with
the 0x38-byte channel object built at line 0x1fb (whose table is the one at RVA `0x951f8`);
listener types 2/3/4/6 are cachegate / postoffice / marketdealer / proxy respectively and type
1 is the world port. Companion helper
`FUN_7ff7c8f93440` (RVA `0x93440`, size 44) simply calls
`FUN_7ff7c8fc0310(param_1+8, param_1+0x48, cmd, &varargs)` to compose one field into a block.

* **cmd 21 (`0x15`)** — post-office delivery/notification.
  **Decompose format `"hiqccqcqqhqhqsssQQqihqs"`** (RVA `0x1320`, `FUN_7ff7c8fc1320(pkt,0x15,…)`).
  Field names come verbatim from the handler's log format:
  `h`=cmd 21, `i`=?, `q`=delivery-id, `c`=post-type, `c`=delivery-reason, `q`=sale-id,
  `q`=service-world-type, `h`=pawn-id, `q`=pawn-service-id, `h`=pawn-owner-wid,
  `q`=pawn-owner-pcdbid, `s`=recipient-wid, `s`=recipient-pcdbid, `s`=recipient-name,
  `Q`=post-title, `Q`=post-message, `q`=?, `i`=?, `h`=?, `q`=?, `s`=? (the trailing fields are
  only exposed as grouped varargs).
* Precondition: same authenticated-session check as the world handlers; failure ⇒
  `[channel], …, not authed session` (error, `MarketAgentPacketHandler.cpp:0x1e`=30).
* Validation (line 0x76=118): all of `recipient-name`, `delivery-id`, `sale-id`, `service-world-type`,
  `pawn-id`, `pawn-service-id`, `pawn-owner-wid`, `pawn-owner-pcdbid`, `recipient-wid` must be
  non-zero (`recipient-pcdbid` is stored as a pointer-shaped `q`). Invalid ⇒ error log
  `invalid parameter` and no reply.
* Decompose failure ⇒ error log `decompose packet fail, cmd:%d, delivery-id…` (line 0x65=101).
* On success: debug log `recv, cmd:%d, delivery-id…` (line 0x7d=125), then allocate a
  **CompleteAuctionJob** from pool `0x7ff7c9016bc0` with ctor `FUN_7ff7c8f8f6d0`
  (RVA `0xf6d0`; vtable `PTR_FUN_7ff7c8fee630`, destructor references
  `Source\CompleteAuctionJob.cpp`), add it to the job manager at `singleton+0x820`
  (`FUN_7ff7c8f83b60`/`FUN_7ff7c8f83f10`), increment refcount under `LOCK()` at `job+0x28`,
  log the trace `0x%016I64X,%d,%d,%d,delivery-id=…, sale-id=…` via `FUN_7ff7c8f843b0`, and
  emit debug `[tranjob],…,spawn, job-id…, cmd:%d, delivery-id…` (line 0x88=136).
  Spawn failure ⇒ error `spawn job fail` (line 0x82=130).
* **No reply packet is composed on this port**; the spawned `CompleteAuctionJob` drives the
  postoffice/marketdealer/world exchanges (its logs are in `CompleteAuctionJob.cpp.c`, e.g.
  `send fail, to:marketdealer(%d), cmd:%d`, and the delivery-id trace at line 0x10b).

---

## 6. Log catalogue (file : line, level, tag)

`level` is the numeric first argument to `FUN_7ff7c8fc3dd0`; names in parentheses.

### 6.1 `Source\MarketServicePacketHandler.cpp` (tag `[world]` / `[tranjob]`)

| cmd / RVA | level | line | message prefix / tag |
|---|---|---|---|
| hello `0x236a0` | 0 error | 61 | `[world], already authed session, session:…` |
| | 0 | 67 (0x43) | `[world], hello req; packet decompose fail` |
| | 0 | 73 (0x49) | `[world], hello fail; market-service packet version mismatch` |
| | 0 | 79 (0x4f) | `[world], hello fail; economy-common packet version mismatch` |
| | 0 | 86 (0x56) | `[world], hello fail; not capable world` |
| | 0 | 94 (0x5e) | `[world], hello fail; ip mismatch, require:%s` |
| | 0 | 101 (0x65) | `[world], hello fail; port mismatch, require:%d` |
| | 0 | 108 (0x6c) | `[world], hello fail; session already exists, old/new` |
| | 0 | 114 (0x72) | `== CRASH == [world], replace world channel fail, wid:%d` (+`FUN_7ff7c8fc3160`) |
| | 1 debug | 119 (0x77) | `[world], close old session, old-session:…` |
| | 3 notice | 132 (0x84) | `[world], hello success, wid:%d, ip:%s, port:%d` |
| 4 `0x23d90` | 0 | 145 (0x91) | `[world], handle fail, not allowed, service-mode:%d, cmd:%d` |
| | 0 | 151 (0x97) | `[world], not authed session` |
| | 0 | 169 (0xa9) | `[world], packet decompose fail, …` |
| | 0 | 175 (0xaf) | `[world], invalid parameter, …` |
| | 0 | 183 (0xb7) | `[world], service not available, …` |
| | 1 | 188 (0xbc) | `[world], recv, from:world(%d), …` |
| | 0 | 194 (0xc2) | `[world], send fail, to:marketdealer, retrieve sale list reqcmd:%d` |
| 7 `0x241b0` | 0 | 209 (0xd1) | not allowed |
| | 0 | 215 (0xd7) | not authed |
| | 0 | 228 (0xe4) | packet decompose fail |
| | 0 | 235 (0xeb) | invalid parameter |
| 10 `0x24530` | 0 | 267 (0x10b) | not allowed |
| | 0 | 273 (0x111) | not authed |
| | 0 | 287 (0x11f) | packet decompose fail |
| | 0 | 294 (0x126) | invalid parameter |
| | 0 | 241 (0xf1) `source\PacketUtil.cpp` | `== CRASH == ASSERT CRASH` (repeat-count assert, also `FUN_7ff7c8fc3160` at `0x9001900`) |
| | 0 | 304 (0x130) | repeat decompose fail |
| | 0 | 248 (0xf8) `source\PacketUtil.cpp` | second `== CRASH == ASSERT CRASH` |
| | 0 | 315 (0x13b) | service not available |
| | 1 | 321 (0x141) | `[world], recv, from:world(%d), …` |
| | 0 | 326 (0x146) | `send fail, to:marketdealer, retrieve bid rank status req` |
| 13 `0x24b50` | 0 | 342,348 | not allowed / not authed |
| | 0 | 373 (0x175) | decompose fail |
| | 0 | 380 (0x17c) | service not available |
| | 0 | 388 (0x184) | spawn job fail |
| | 1 | 397 (0x18d) | `[tranjob],…,spawn, …` |
| 16 `0x25340` | 0 | 413,419 | not allowed / not authed |
| | 0 | 433,440,447,455 | decompose fail / invalid parameter / service not available / spawn job fail |
| | 1 | 463 (0x1cf) | `[tranjob] … spawn` |
| 19 `0x257d0` | 0 | 479,485 | not allowed / not authed |
| | 0 | 533 (0x215) | `registersalereq decompose packet fail` |
| | 1 | 556 (0x22c) | `sale-item-list of registersalereq decompose packet fail` (level 1 despite "fail") |
| | 1 | 561 (0x231) | `decompose packet success, …` |
| | 0 | 565 (0x235) | service not available |
| | 0 | 573 (0x23d) | spawn job fail |
| | 1 | 580 (0x244) | `[tranjob] … spawn` |
| 22 `0x25d30` | 0 | 609,615 | not allowed / not authed |
| | 0 | 629,636,644 | decompose fail / service not available / spawn job fail |
| | 1 | 652 (0x28c) | `[tranjob] … spawn` |
| 25 `0x26180` | 0 | 668,674 | not allowed / not authed |
| | 0 | 687,694,702 | decompose fail / service not available / spawn job fail |
| | 1 | 710 (0x2c6) | `[tranjob] … spawn` |
| 28 `0x26590` | 0 | 726,732 | not allowed / not authed |
| | 0 | 754,769,777 | decompose fail / service not available / spawn job fail |
| | 1 | 785 (0x311) | `[tranjob] … spawn` |
| 31 `0x26cc0` | 0 | 801,807 | not allowed / not authed |
| | 0 | 822,829,837 | decompose fail / service not available / spawn job fail |
| | 1 | 845 (0x34d) | `[tranjob] … spawn` |
| 34 `0x27110` | 0 | 861,867 | not allowed / not authed |
| | 0 | 882,889,897 | decompose fail / service not available / spawn job fail |
| | 1 | 905 (0x389) | `[tranjob] … spawn` |
| 37 `0x27590` | 0 | 921,927 | not allowed / not authed |
| | 0 | 942,949,957 | decompose fail / service not available / spawn job fail |
| | 1 | 965 (0x3c5) | `[tranjob] … spawn` |
| 40 `0x27a40` | 0 | 981,987 | not allowed / not authed |
| | 0 | 1000 (0x3e8) | decompose fail |
| | 0 | 1007,1015 | service not available / spawn job fail |
| | 1 | 1023 (0x3ff) | `[tranjob] … spawn` |
| 43 `0x27e90` | 0 | 1039,1045 | not allowed / not authed |
| | 0 | 1066 (0x42a) | decompose fail |
| | 0 | 1080 (0x438) | spawn job fail |
| | 1 | 1088 (0x440) | `[tranjob] … spawn` |
| 46 `0x28490` | 0 | 1104,1110 | not allowed / not authed |
| | 0 | 1125,1139 | decompose fail / spawn job fail |
| | 1 | 1147 (0x47b) | `[tranjob] … spawn` |
| 49 `0x28890` | 0 | 1163,1169 | not allowed / not authed |
| | 0 | 1185,1199 | decompose fail / spawn job fail |
| | 1 | 1207 (0x4b7) | `[tranjob] … spawn` |
| 52 `0x28cb0` | 0 | 1227 (0x4cb) | `[world], handle fail, not allowed, service-mode:%d, cmd:%d` (rejects **mode 1**) |
| | 0 | 1234 (0x4d2) | not authed |
| | 0 | 1263 (0x4ef) | `[world], packet decompose fail, … game-account-id…` |
| | 0 | 1276 (0x4fc) | `[world], recv ok, from:world(%I64d), …` |
| | 0 | 1296 (0x510) | `[world], already requested, tid:…` |
| | 0 | 1317 (0x525) | failed to add ProxyAuthManager |
| | 0 | 1328 (0x530) | failed to allocate ProxyTran |
| | 0 | 1343 (0x53f) | failed to add transaction manager |
| | 0 | 1356 (0x54c) | failed to update ProxyAuthManager |
| | 0 | 1367 (0x557) | `[world], get marketreader fail…` (level 1) |
| | 1 | 1378 (0x562) | `[world], send fail, to:marketreader, search item req…` |
| 55 `0x29f00` | 0 | 1405,1411 | not allowed / not authed |
| | 0 | 1424,1430 | packet decompose fail / invalid parameter |
| 58 `0x2a260` | 0 | 1463,1469 | not allowed / not authed |
| | 0 | 241 (0xf1) / 248 (0xf8) `source\PacketUtil.cpp` | `== CRASH == ASSERT CRASH` (repeat reader) |
| | 0 | 1492 (0x5d4) | invalid parameter |
| | 0 | 1514 (0x5ea) | repeat packet decompose fail |
| | 1 | 1542 (0x606) | `[world], recv, from:world(%d), …` |
| | 0 | 1547 (0x60b) | `send fail, to:marketdealer, cancel reservation list req` |
| 61 `0x2a8c0` | 0 | 1565,1571 | not allowed / not authed |
| | 0 | 1585,1592 | packet decompose fail / service not available |
| | 1 | 1601,1606,1611 | get marketreader fail / recv / `send fail, to:marketreader, retrieve instant sale item lowest price req` |

### 6.2 `Source\MarketSearchServicePacketHandler.cpp` (tag `[proxy]`)

| cmd / RVA | level | line | message |
|---|---|---|---|
| 3 `0x223d0` | 0 | 91 (0x5b) | `[proxy], decompose fail, cmd:%d` |
| | 0 | 97 (0x61) | `[proxy], invalid parameter, cmd:%d` |
| | 0 | 102 (0x66) | `[proxy], mismatch proxyservice-packet-version, recv:%d, req:%d` |
| | 1 | 107 (0x6b) | `[proxy], recv, cmd:%d, proxy-service-version:%d, service-id:…` |
| | 0 | 114 (0x72) | `[proxy], packet compose fail, cmd:%d` |
| | 0 | 123 (0x7b) | `[proxy], repeat packet compose fail, cmd:%d` |
| | 3 | 133 (0x85) | `[proxy], send ok, cmd:%d, service-id:…, marketsearchservice-packet-version:%d` |
| 13 `0x227a0` | 0 | 142 (0x8e) | `[proxy], invalid session` |
| | 0 | 173 (0xad) | `[proxy], packet decompose fail, unknown error, cmd:%d, game-account-id:…` |
| | 0 | 180 (0xb4) | `[proxy], invalid parameter, cmd:%d, …` |
| | 1 | 184 (0xb8) | `[proxy], recv, cmd:%d, game-account-id:…, searcher-pcid…` |
| | 0 | 189 (0xbd) | `[proxy], service not available, cmd:%d, …` |
| | 0 | 204 (0xcc) | `[proxy], failed to allocate ProxyTran, cmd:%d, …` |
| | 0 | 217 (0xd9) | `[proxy], failed to add transaction manager, cmd:%d, …` |
| | 0 | 228 (0xe4) | `[proxy], failed to allocate ProxyAuthInfo, cmd:%d, …` |
| | 0 | 238 (0xee) | `[proxy], failed to add ProxyAuthManager, cmd:%d, …` |
| | 0 | 247 (0xf7) | `[proxy], send ok, cmd:%d, fail-reason:%d` |
| | 1 | 255 (0xff) | `[proxy], get marketreader fail, cmd:%d, …` |
| | 1 | 262 (0x106) | `[proxy], send fail, to:marketreader, search item req, cmd:%d, …` |
| | 0 | 276 (0x114) | `[proxy], fail to delete in authmgr, cmd:%d, …` |
| | 0 | 288 (0x120) | `[proxy], marketreader send fail, rollback_tran, cmd:%d, …` |

### 6.3 `Source\ProxyChannel.cpp` (tag `[channel]`)

| RVA | level | line | message |
|---|---|---|---|
| `0x2c2e0` | 3 | 41 (0x29) | `[channel], …, accept` |
| `0x2c320` | 0 | 47 (0x2f) | `== CRASH == [channel], …, connect, invalid call` (+`FUN_7ff7c8fc3160` at `0x7ff7c8ffd020`) |
| `0x2c390` | 3 | 53 (0x35) | `[channel], …, close` |
| `0x2c3d0` | 1 | 98 (0x62) | `handle start, cmd:%d` |
| | 1 | 100 | `handle end, cmd:%d` |
| | 0 | 94 (0x5e) | `handle fail, no such proxy service cmd, cmd:%d` |
| | 0 | 72 (0x48) | `handle fail, no such market search cmd, cmd:%d` |
| `0x2c5c0` | 0 | 115 (0x73) | `send fail, cmd:%d` |
| | 1 | 216 (0xd8) | `send ok, cmd:%d, game-account-id:…` |
| | 0 | 222 (0xde) | `send fail, compose fail, cmd:%d` |
| `0x2cd10` | 0 | 230 (0xe6) | `send fail, invalid session, cmd:%d, …, pcdbid, reason` |
| | 0 | 240 (0xf0) | `send fail, compose fail, cmd:%d, …` |
| | 1 | 245 (0xf5) | `send ok, cmd:%d, …, pcdbid, reason` |
| init (`MarketAgent.cpp:0x20e`) | 1 | 35 (0x23) | `[channel], …, proxy session handler initialized, proxy-packet-handler:%p, market-search-handler:%p, market-search-fragment-flags:%p` |

### 6.4 `Source\MarketAgentPacketHandler.cpp` (tag `[channel]` / `[tranjob]`)

| RVA | level | line | message |
|---|---|---|---|
| `0x12bc0` | 0 | 30 (0x1e) | `[channel], …, not authed session` |
| | 0 | 76 (0x4c) | (job alloc, `MarketAgent\MarketAgent.cpp:0xd7` reference) |
| | 0 | 101 (0x65) | `[channel], …, decompose packet fail, cmd:%d, delivery-id…` |
| | 0 | 118 (0x76) | `[channel], …, invalid parameter` |
| | 1 | 125 (0x7d) | `[channel], …, recv, cmd:%d, delivery-id…` |
| | 0 | 130 (0x82) | `[channel], …, spawn job fail, cmd:%d, delivery-id…` |
| | 1 | 136 (0x88) | `[tranjob], …, spawn, job-id:…, cmd:%d, delivery-id…` |
| | 0 | 145 (0x91) | (release job reference) |

### 6.5 `Source\WorldChannel.cpp` (tag `[channel]`)

Every one of the 25 reply senders (§1.3) has the same three logs; only the source line number
changes (it advances by `0x21`/`0x22` per sender through the file):

* level 1 — `[channel], 0x%.16I64X, %I64d, send, cmd:%d` — the line of the `FUN_7ff7c8fc0150`
  call. The first senders use 599 (`0x257`, cmd `0xe`), 0x272=626 (`0xf`), 0x28d=653 (`0x11`),
  0x2a8=680 (`0x12`), 0x2c3=707 (`0x14`), 0x2de=734 (`0x15`) …; the four bulk senders are
  at 0x5df=1503 (cmd `0x6`), 0x5fc=1532 (`0x9`), 0x66e=1646 (`0xc`), and the proxy ones at
  0x74e=1870 (`0x36`), 0x774=1908 (`0x39`), 0x7a8=1960 (`0x3b`), 0x7c8=1992 (`0x3c`),
  0x7e8=2024 (`0x3e`), 0x808=2056 (`0x3f`).
* level 0 — `[channel], …, send fail, compose fail, cmd:%d` — typically six lines *before*
  the success log (e.g. 0x251=593 for cmd `0xe`, 0x26c=620 for `0xf`).
* level 0 — `[channel], …, send fail, not connected, cmd:%d` — sixteen lines before the
  success log (e.g. 0x247=583 for cmd `0xe`, 0x262 for `0xf`).
All also log a channel-release trace to
`E:\DailyBuild01\MarketAgent-GARENA-0.0.210\depot\Branch\210GRN\Program\Server\BloodLib\include\Channel.h:0x34`.

---

## 7. Notes / caveats

* Field names beyond the first 6–10 positions are reconstructed from each handler's own log
  format string and from the matching `MarketDealerChannel` / `MarketReaderChannel` / `WorldChannel`
  send format; where the decompiler collapsed a varargs group into one pointer (e.g.
  `"hiqqqqiQcccQqihiiccs"`), only the width/order is certain, not the semantic label.
* `MarketAgentPacketHandler.cpp.c:76` (source line 0x4c) references a scratch allocation of
  `0x828` bytes — that is the `CompleteAuctionJob` object, not a wire field.
* The `E` character is a 2-byte field, not a terminator; `;` is the only no-byte format char.
* Handler tables are static data in `.data` (RVA `0x94528` etc.); the decompiler does not render
  them as code, so the cmd → handler association above was verified by scanning the PE for the
  handler VAs and confirming the 21-entry ordering at `0x18`-byte stride.
* Helper scripts created for this analysis (read-only, no writes to `D:\service`):
  `analysis/extract_logs.py`, `extract_logs2.py`, `find_ptrs.py`, `dump_table.py`, `dump_entries.py`.
