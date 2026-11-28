# MarketAgent transaction jobs — wire protocol report

Scope: the 14 job modules in `analysis/decomp/*Job.cpp.c`, plus `PacketUtil.cpp.c`,
`PacketUtil.h.c`, `Packet.cpp.c`, `PacketBuffer.cpp.c`, `MarketServicePacketHandler.cpp.c`,
`MarketAgentPacketHandler.cpp.c`, `MarketDealerPacketHandler.cpp.c`,
`MarketDealerChannel.cpp.c`, `WorldChannel.cpp.c`, `PostOfficeChannel.cpp.c`,
`CacheGateChannel.cpp.c`. No source for the job modules exists in the tree; all job
facts below come from the Ghidra pseudo-code.

**RVA convention.** Ghidra's `sub_XXXXX` labels are image-relative virtual addresses;
image base is `0x7ff7c8f80000` (e.g. `FUN_7ff7c8f871f0` = RVA `0x71F0`). All RVAs
below are written as `0x.....`.

---

## 1. The field-format mini-language

Every packet body is described by an ASCII string; each character is one field,
all little-endian. The field engine is `FUN_7ff7c8fcb980` (compose, **RVA 0x4B980**,
`source\PacketBuffer.cpp` lines 0xb1/0xbc) and `FUN_7ff7c8fcbd10` (decompose,
**RVA 0x4BD10**, lines 0x193/0x19d) in `PacketBuffer.cpp.c`. Both switch on the
format character; the pointer-advance arithmetic in those switches gives the widths.

| Char | Width | C type / meaning | Compose vararg | Decompose out-arg | Evidence |
|---|---|---|---|---|---|
| `c` | 1 | `u8` / `unsigned char` | `int` | `u8*` | 0x4B980 / 0x4BD10 cases `Q`,`c` |
| `Q` | 1 | `u8` / `unsigned char` | `int` | `u8*` | same |
| `h` | 2 | `u16` / `short` | `int` | `u16*` | cases `C`,`E`,`U`,`h`,`u` |
| `E` | 2 | `u16` (fail reason / result code) | `int` | `u16*` | same; used as `hqE` in every fail reply |
| `U` | 2 | `u16` | `int` | `u16*` | same |
| `u` | 2 | `u16` (undocumented alias) | `int` | `u16*` | same |
| `C` | 2 | `u16` repeat count — **only when driven by PacketUtil**; otherwise a plain `u16` | `int` (normally written by `BeginRepeat`) | `u16*` | 0x4B980/0x4BD10 treat it as 2 bytes; PacketUtil.cpp.c 0x40770/0x40870/0x40E40 treat it as `C … ;` block |
| `i` | 4 | `u32` / `int` | `int` | `u32*` | cases `d`,`f`,`i` |
| `d` | 4 | `u32` / `int` | `int` | `u32*` | same |
| `f` | 4 | `float` | `double` (narrowed) | `float*` | case `f`: `*(float*)w = (float)va_arg(ap,double)` |
| `q` | 8 | `u64` / `long long` | `u64` | `u64*` | case `q`; pointer advances by 4 `short` units |
| `o` | 16 | raw 16-byte value (GUID/account id) | pointer to 16 bytes | pointer to 16 bytes | case `o`: two `movq` copies |
| `s` | `2 + 2*n` | counted UTF-16LE string | `const wchar_t*` NUL-terminated | `(wchar_t* buf, short cap)`; cap ≥ n+1 | case `s`; `u16` count then UTF-16 chars |
| `b` | `2 + n` | counted byte string | `(const void* data, int len)` | `(void* buf, short* lenInOut)` | cases `K`,`b`; `u16` count then bytes |
| `K` | `2 + n` | counted byte string (alias of `b`) | same | same | same |
| `P` | `5 + n` | property: `u8 type, u16 id, u16 len, bytes` | `(int type,int id,const void* data,int len)` | `(u8* type,u16* id,void* buf,short* cap)` | case `P` |
| `;` | 0 | end of a `C` repeat block; no field | — | — | `continue` in both engines; PacketUtil treats `;` as closing `C` |

Notes from `PacketUtil.cpp.c` itself:

* **RVA 0x40770** (`FUN_7ff7c8fc0770`) scans a format: asserts the char before the
  cursor is `'C'`, then walks forward incrementing a nesting counter on `'C'` and
  decrementing on `';'` until it reaches zero — i.e. `C … ;` is a nested repeat block.
* **RVA 0x40870** (`FUN_7ff7c8fc0870`, `BeginRepeat`) asserts the current char is `'C'`,
  reserves two bytes in the packet, writes a zero `u16` count there, and advances the
  cursor past `'C'`. Depth is capped at 3 (`"too many nested Repeat Format"`).
* **RVA 0x40E40** is the same `C`/`;` nesting scanner used by `EndRepeat` (**RVA
  0x40B40**); **RVA 0x41010** (`PushRepeatCount`) writes a `u16` count; **RVA 0x40DB0**
  (`AdjustCounts`) patches the stored count when a packet is split across buffers.
* Concrete repeat formats observed: `"hqhqCq;"` (MarketDealerChannel **0x17660**),
  `"hqhqCQqq;"` (MarketDealerChannel **0x178E0**, PacketUtil.cpp.c **0x1F380**),
  `"hqqCq;"` (MarketServicePacketHandler **RVA 0x24530**), `"hqhChc;"`
  (MarketSearchServicePacketHandler **RVA 0x223D0**).

Compose/decompose entry points used by the jobs and their channels:

| Function | RVA | Role |
|---|---|---|
| `FUN_7ff7c8fc0150` | 0x40150 | `Channel::Send` — composes body with the format and sends; signatures seen as `(packet, "fmt", cmd, …)` |
| `FUN_7ff7c8fc0580` | 0x40580 | packet-body decompose; skips the 2-byte header, then calls the field engine (0x4BD10) |
| `FUN_7ff7c8fc0620` | 0x40620 | PacketUtil-driven decompose of a variable-length block (`pdr`, count, format) |
| `FUN_7ff7c8fc8060` → `FUN_7ff7c8fc80f0` | 0x48060 → 0x480F0 | session reply compose; calls field engine 0x4B980 |
| `FUN_7ff7c8fc1320` | 0x41320 | compose/decompose N fields through a PacketUtil cursor |
| `FUN_7ff7c8f81040` | 0x11040 | PacketUtil `SetFormat(fmt, startIndex)` (vtable +0x08 inlined form) |
| `FUN_7ff7c8fbfff0` | 0x3FFF0 | initialises a PacketUtil cursor for a compose |

---

## 2. Command numbering

Each service has **three** command numbers: a wire command on the service channel,
an internal 0xa00000xx / 0x9000001 event used by the transaction job, and three
0x7000xxxx reply events (OK / FAIL / TIMEOUT). The world-side reply wire commands
are consecutive: `wire request + 1` = OK, `+ 2` = FAIL/timeout.

| Job | Job dispatch RVA | Wire req cmd | Req event | OK event | FAIL event | Timeout event | Wire OK cmd | Wire FAIL cmd |
|---|---|---|---|---|---|---|---|---|
| ReserveSale | 0x34600 | 0x0d | 0xa000001 | 0x7000001 | 0x7000002 | 0x7000003 | 0x0e | 0x0f |
| CancelSaleReservation | 0xE910 | 0x10 | 0xa000002 | 0x7000004 | 0x7000005 | 0x7000006 | 0x11 | 0x12 |
| RegisterSale | 0x31630 | 0x13 | 0xa000003 | 0x7000007 | 0x7000008 | 0x7000009 | 0x14 | 0x15 |
| UpdateSalePrice | 0x363D0 | 0x16 | 0xa000004 | 0x700000a | 0x700000b | 0x700000c | 0x17 | 0x18 |
| AbandonSale | 0x8040 | 0x19 | 0xa000005 | 0x700000d | 0x700000e | 0x700000f | 0x1a | 0x1b |
| ReserveBid | 0x32790 | 0x1c | 0xa000006 | 0x7000010 | 0x7000011 | 0x7000012 | 0x1d | 0x1e |
| CancelBidReservation | 0xCAC0 | 0x1f | 0xa000007 | 0x7000013 | 0x7000014 | 0x7000015 | 0x20 | 0x21 |
| RegisterBid | 0x2F7F0 | 0x22 | 0xa000008 | 0x7000016 | 0x7000017 | 0x7000018 | 0x23 | 0x24 |
| UpdateBidPrice | 0x354F0 | 0x25 | 0xa000009 | 0x7000019 | 0x700001a | 0x700001b | 0x26 | 0x27 |
| AbandonBid | 0x71F0 | 0x28 | 0xa00000a | 0x700001c | 0x700001d | 0x700001e | 0x29 | 0x2a |
| ReservePurchase | 0x336B0 | 0x2b | 0xa00000b | 0x700001f | 0x7000020 | 0x7000021 | 0x2c | 0x2d |
| CancelPurchaseReservation | 0xD9F0 | 0x2e | 0xa00000c | 0x7000022 | 0x7000023 | 0x7000024 | 0x2f | 0x30 |
| RegisterPurchase | 0x306F0 | 0x31 | 0xa00000d | 0x7000025 | 0x7000026 | 0x7000027 | 0x32 | 0x33 |
| CompleteAuction | 0xF840 | 0x9000001 (event only) | 0x9000001 | 0x7000028 … 0x7000039 | see §4.14 | per phase | — | — |

World-side request handlers (which decompose the request format and spawn the job):
0xa000001…0xa00000d live at RVAs **0x24B50, 0x25340, 0x257D0, 0x25D30, 0x26180,
0x26590, 0x26CC0, 0x27110, 0x27590, 0x27A40, 0x27E90, 0x28490, 0x28890** respectively
(`MarketServicePacketHandler.cpp.c`). 0x9000001 is handled by
`FUN_7ff7c8f92bc0` (**RVA 0x12BC0**, `MarketAgentPacketHandler.cpp.c`).

Market-dealer reply handlers that turn the dealer's packets into 0x7000xxxx events
are at consecutive RVAs **0x19660, 0x198F0, 0x19B70, 0x19DD0, 0x1A050, 0x1A2B0,
0x1A520, 0x1A780, 0x1AA00, 0x1AC60, 0x1AEE0, 0x1B170, 0x1B3F0, 0x1B650,
0x1B8D0, 0x1BB30, 0x1BDB0, 0x1C010, 0x1C290, 0x1C4F0, 0x1C770, 0x1CA00,
0x1CC80, 0x1CEE0, 0x1D160, 0x1D3C0, 0x1D640, 0x1D8A0, …** — each decomposes one
reply format and looks the job up by the `q` service-tid.

---

## 3. Per-job tables

Common state machine (all jobs): `state 1` = request received, store fields and
transition to 2 (or to 99 on bad parameters); `state 2` = waiting for dealer reply;
`state 99` = finished (logs the final `0x%016I64X,%d,%d,%d,` transaction line).
A NULL event at state 2 means the timer fired → timeout handler. Every job's
"unhandled event" path logs `unhandled event occurs, event:0x%.8X` and leaves the
job in its current state. Reused fail/timeout handlers always send the FAIL reply
to the world and then go to state 99.

### 3.1 ReserveSaleJob — `analysis/decomp/ReserveSaleJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Reserve a sale (create an auction listing) on behalf of a world. |
| Request command | wire `0x0d`; event `0xa000001` (handler RVA 0x24B50; job RVA 0x34600). |
| Request fields | format `"hqQhqossqii"` (decompose at 0x24B50+; forward at MarketDealerChannel RVA 0x13CA0, cmd 0x0d): `h` cmd, `q` game-tid, `Q` sale-type, `h` seller-wid, `q` seller-pcdbid, `o` seller-account (16 B GUID), `s` seller-world-name, `s` seller-name, `q` sale-price, `i` concurrent-sale-count-bonus, `i` accumulated-sale-count-bonus. |
| Reply commands | OK event `0x7000001` (RVA 0x19660, fmt `"hqq"`: `q` service-tid, `q` sale-id); FAIL event `0x7000002` (RVA 0x198F0, fmt `"hqE"`: `q` service-tid, `E` fail-reason); TIMEOUT event `0x7000003` (internal, no packet). |
| Reply to world | OK `"hqq"` cmd `0x0e` (WorldChannel RVA 0x370C0); FAIL/timeout `"hqE"` cmd `0x0f` (RVA 0x372F0). |
| Failure / timeout | Send-to-dealer failure → log `send fail, to:marketdealer`, send FAIL to world, state 99. FAIL reply → log `reserve fail` + `reason`; TIMEOUT → log `reserve timeout`. Both send FAIL (`reason=%d`) and state 99. |
| Exact format strings | request/decompose `"hqQhqossqii"`; immediate service-unavailable/spawn-fail reply `"hqE"` (0x0f); OK event `"hqq"`; FAIL event `"hqE"`; world OK `"hqq"` (0x0e); world FAIL `"hqE"` (0x0f). |

### 3.2 CancelSaleReservationJob — `analysis/decomp/CancelSaleReservationJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Cancel a reservation on a sale. |
| Request command | wire `0x10`; event `0xa000002` (handler RVA 0x25340; job RVA 0xE910). |
| Request fields | `"hqqq"` (handler RVA 0x25340; forward RVA 0x13F60, cmd 0x10): `h` cmd, `q` game-tid, `q` sale-id, `q` seller-pcdbid. |
| Reply commands | OK `0x7000004` (RVA 0x19B70, `"hq"`: service-tid); FAIL `0x7000005` (RVA 0x19DD0, `"hqE"`: service-tid + reason); TIMEOUT `0x7000006`. |
| Reply to world | OK `"hq"` cmd `0x11` (RVA 0x37530); FAIL/timeout `"hqE"` cmd `0x12` (RVA 0x37750). |
| Failure / timeout | FAIL → log `get, reason:%d`, send FAIL with reason; TIMEOUT → log `timeout`; both state 99. NULL payload / bad event id at state 2 also handled with FAIL + state 99. |
| Exact format strings | request `"hqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.3 RegisterSaleJob — `analysis/decomp/RegisterSaleJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Register a sale together with its list of sale items. |
| Request command | wire `0x13`; event `0xa000003` (handler RVA 0x257D0; job RVA 0x31630). |
| Request fields | `"hiqqqqiQcccQqihiiccs"` with `startIndex = 2` (the leading `hi` is the header). First 5 body fields: `q` game-tid, `q` sale-id, `q` seller-pcdbid, `q` pawn-id, `i` sale-duration; remaining 13: `Q c c c Q q i h i i c c s` (names beyond sale-duration are not present in the log strings). Handler decomposes 5 fields then 13 fields via `FUN_7ff7c8fc1320` (RVA 0x41320). Forward: MarketDealerChannel RVA 0x141A0 calls `FUN_7ff7c8f81040` (RVA 0x11040) with the same format. |
| Reply commands | OK `0x7000007` (RVA 0x1A050, `"hq"`); FAIL `0x7000008` (RVA 0x1A2B0, `"hqE"`); TIMEOUT `0x7000009`. |
| Reply to world | OK `"hq"` cmd `0x14` (RVA 0x37990); FAIL/timeout `"hqE"` cmd `0x15` (RVA 0x37BB0). |
| Failure / timeout | NULL request world or `sale_item == NULL` at state 1 → log `check param fail` and abort. Send-to-dealer failure → FAIL to world + state 99. FAIL → `register sale fail, reason:%d`; TIMEOUT → `register sale timeout`; both FAIL to world + state 99. |
| Exact format strings | request `"hiqqqqiQcccQqihiiccs"` (start index 2), immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.4 UpdateSalePriceJob — `analysis/decomp/UpdateSalePriceJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Change the asking price of an existing sale. |
| Request command | wire `0x16`; event `0xa000004` (handler RVA 0x25D30; job RVA 0x363D0). |
| Request fields | `"hqqqq"` (forward RVA 0x14880, cmd 0x16): `h` cmd, `q` game-tid, `q` sale-id, `q` seller-pcdbid, `q` new-sale-price. |
| Reply commands | OK `0x700000a` (RVA 0x1A520, `"hq"`); FAIL `0x700000b` (RVA 0x1A780, `"hqE"`); TIMEOUT `0x700000c`. |
| Reply to world | OK `"hq"` cmd `0x17` (RVA 0x37DF0); FAIL/timeout `"hqE"` cmd `0x18` (RVA 0x38010). |
| Failure / timeout | Standard: FAIL → `update sale price fail, reason:%d`; TIMEOUT → `update sale price timeout`; send FAIL (`reason=%d`) then state 99. Send-to-dealer failure also FAILs to world and state 99. |
| Exact format strings | request `"hqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.5 AbandonSaleJob — `analysis/decomp/AbandonSaleJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Abandon/cancel an active sale. |
| Request command | wire `0x19`; event `0xa000005` (handler RVA 0x26180; job RVA 0x8040). |
| Request fields | `"hqqq"` (forward RVA 0x14AC0, cmd 0x19): `h` cmd, `q` game-tid, `q` sale-id, `q` seller-pcdbid. |
| Reply commands | OK `0x700000d` (RVA 0x1AA00, `"hq"`); FAIL `0x700000e` (RVA 0x1AC60, `"hqE"`); TIMEOUT `0x700000f`. |
| Reply to world | OK `"hq"` cmd `0x1a` (RVA 0x38250); FAIL/timeout `"hqE"` cmd `0x1b` (RVA 0x38470). |
| Failure / timeout | NULL request world → `check param fail; request world is null` (CRASH path at RVA 0x81A0). FAIL → `abandon sale fail` + reason; TIMEOUT → `abandon sale timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.6 ReserveBidJob — `analysis/decomp/ReserveBidJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Reserve a bid on a sale. |
| Request command | wire `0x1c`; event `0xa000006` (handler RVA 0x26590; job RVA 0x32790). |
| Request fields | `"hqqhqossq"` (forward RVA 0x14D00, cmd 0x1c): `h` cmd, `q` game-tid, `q` sale-id, `h` bidder-wid, `q` bidder-pcdbid, `o` bidder-account, `s` bidder-world-name, `s` bidder-name, `q` bidder-price. |
| Reply commands | OK `0x7000010` (RVA 0x1AEE0, `"hqq"`: service-tid + bid-id); FAIL `0x7000011` (RVA 0x1B170, `"hqE"`); TIMEOUT `0x7000012`. |
| Reply to world | OK `"hqq"` cmd `0x1d` (RVA 0x386B0); FAIL/timeout `"hqE"` cmd `0x1e` (RVA 0x388E0). |
| Failure / timeout | Standard. OK logs `get, sale-id, bid-id` and replies with bid-id; FAIL logs `reserve fail reason:%d`; TIMEOUT logs `reserve timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqhqossq"`, immediate fail `"hqE"`, OK event `"hqq"`, FAIL event `"hqE"`, world OK `"hqq"`, world FAIL `"hqE"`. |

### 3.7 CancelBidReservationJob — `analysis/decomp/CancelBidReservationJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Cancel a bid reservation. |
| Request command | wire `0x1f`; event `0xa000007` (handler RVA 0x26CC0; job RVA 0xCAC0). |
| Request fields | `"hqqqq"` (forward RVA 0x14FA0, cmd 0x1f): `h` cmd, `q` game-tid, `q` sale-id, `q` bid-id, `q` bidder-pcid. |
| Reply commands | OK `0x7000013` (RVA 0x1B3F0, `"hq"`); FAIL `0x7000014` (RVA 0x1B650, `"hqE"`); TIMEOUT `0x7000015`. |
| Reply to world | OK `"hq"` cmd `0x20` (RVA 0x38B20); FAIL/timeout `"hqE"` cmd `0x21` (RVA 0x38D40). |
| Failure / timeout | NULL event / failed event-id check at state 2 → FAIL + state 99; FAIL → `get, reason:%d`; TIMEOUT → log `timeout`; both send FAIL with reason and state 99. |
| Exact format strings | request `"hqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.8 RegisterBidJob — `analysis/decomp/RegisterBidJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Register a bid (with pawn id). |
| Request command | wire `0x22`; event `0xa000008` (handler RVA 0x27110; job RVA 0x2F7F0). |
| Request fields | `"hqqqqq"` (forward RVA 0x151E0, cmd 0x22): `h` cmd, `q` game-tid, `q` sale-id, `q` bid-id, `q` bidder-pcid, `q` pawn-id. |
| Reply commands | OK `0x7000016` (RVA 0x1B8D0, `"hq"`); FAIL `0x7000017` (RVA 0x1BB30, `"hqE"`); TIMEOUT `0x7000018`. |
| Reply to world | OK `"hq"` cmd `0x23` (RVA 0x38F80); FAIL/timeout `"hqE"` cmd `0x24` (RVA 0x391A0). |
| Failure / timeout | NULL request world → `check param fail, null request world`. Duplicate request → `check register bid already requested` + FAIL with reason + state 99. FAIL → `register bid fail, reason:%d`; TIMEOUT → `register bid timeout`; send FAIL + state 99. |
| Exact format strings | request `"hqqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.9 UpdateBidPriceJob — `analysis/decomp/UpdateBidPriceJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Change max dealing price / extra bid price of a bid. |
| Request command | wire `0x25`; event `0xa000009` (handler RVA 0x27590; job RVA 0x354F0). |
| Request fields | `"hqqqqqq"` (forward RVA 0x15430, cmd 0x25): `h` cmd, `q` game-tid, `q` sale-id, `q` bid-id, `q` bidder-pcid, `q` max-dealing-price, `q` extra-bid-price. |
| Reply commands | OK `0x7000019` (RVA 0x1BDB0, `"hq"`); FAIL `0x700001a` (RVA 0x1C010, `"hqE"`); TIMEOUT `0x700001b`. |
| Reply to world | OK `"hq"` cmd `0x26` (RVA 0x393E0); FAIL/timeout `"hqE"` cmd `0x27` (RVA 0x39600). |
| Failure / timeout | Standard: FAIL logs `update bid price fail, reason:%d`; TIMEOUT logs `update bid price timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.10 AbandonBidJob — `analysis/decomp/AbandonBidJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Abandon an existing bid. |
| Request command | wire `0x28`; event `0xa00000a` (handler RVA 0x27A40; job RVA 0x71F0). |
| Request fields | `"hqqqq"` (forward RVA 0x15690, cmd 0x28): `h` cmd, `q` game-tid, `q` sale-id, `q` bid-id, `q` bidder-pcid. |
| Reply commands | OK `0x700001c` (RVA 0x1C290, `"hq"`); FAIL `0x700001d` (RVA 0x1C4F0, `"hqE"`); TIMEOUT `0x700001e`. The FAIL handler switches on the reason (`0x3e`…`0x45`, RVA 0x79B0). |
| Reply to world | OK `"hq"` cmd `0x29` (RVA 0x39840); FAIL/timeout `"hqE"` cmd `0x2a` (RVA 0x39A60). |
| Failure / timeout | NULL request world → CRASH (`check param fail; request world is null`, RVA 0x7350). Send-to-dealer failure → FAIL to world + state 99. FAIL → `abandon bid fail` + reason; TIMEOUT → `abandon bid timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.11 ReservePurchaseJob — `analysis/decomp/ReservePurchaseJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Reserve a purchase of a sale item. |
| Request command | wire `0x2b`; event `0xa00000b` (handler RVA 0x27E90; job RVA 0x336B0). |
| Request fields | `"hqqhqossq"` (forward RVA 0x158D0, cmd 0x2b): `h` cmd, `q` game-tid, `q` sale-id, `h` purchaser-wid, `q` purchaser-pcdbid, `o` purchaser-account, `s` purchaser-world-name (inferred from symmetry with ReserveBid; log string is truncated after the GUID), `s` purchaser-name, `q` purchase-price. |
| Reply commands | OK `0x700001f` (RVA 0x1C770, `"hqq"`: service-tid + purchase-id); FAIL `0x7000020` (RVA 0x1CA00, `"hqE"`); TIMEOUT `0x7000021`. |
| Reply to world | OK `"hqq"` cmd `0x2c` (RVA 0x39CA0); FAIL/timeout `"hqE"` cmd `0x2d` (RVA 0x39ED0). |
| Failure / timeout | Standard: OK logs `get, sale-id, purchase-id`; FAIL → `reserve fail reason:%d`; TIMEOUT → `reserve timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqhqossq"`, immediate fail `"hqE"`, OK event `"hqq"`, FAIL event `"hqE"`, world OK `"hqq"`, world FAIL `"hqE"`. |

### 3.12 CancelPurchaseReservationJob — `analysis/decomp/CancelPurchaseReservationJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Cancel a purchase reservation. |
| Request command | wire `0x2e`; event `0xa00000c` (handler RVA 0x28490; job RVA 0xD9F0). |
| Request fields | `"hqqqq"` (forward RVA 0x15B70, cmd 0x2e): `h` cmd, `q` game-tid, `q` sale-id, `q` purchase-id, `q` purchaser-pcdbid. |
| Reply commands | OK `0x7000022` (RVA 0x1CC80, `"hq"`); FAIL `0x7000023` (RVA 0x1CEE0, `"hqE"`); TIMEOUT `0x7000024`. |
| Reply to world | OK `"hq"` cmd `0x2f` (RVA 0x3A110); FAIL/timeout `"hqE"` cmd `0x30` (RVA 0x3A330). |
| Failure / timeout | NULL event / bad event id → FAIL + state 99; FAIL → `get, reason:%d`; TIMEOUT → `timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.13 RegisterPurchaseJob — `analysis/decomp/RegisterPurchaseJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Register a completed purchase (with pawn id). |
| Request command | wire `0x31`; event `0xa00000d` (handler RVA 0x28890; job RVA 0x306F0). |
| Request fields | `"hqqqqq"` (forward RVA 0x15DB0, cmd 0x31): `h` cmd, `q` game-tid, `q` sale-id, `q` purchase-id, `q` purchaser-pcdbid, `q` pawn-id. |
| Reply commands | OK `0x7000025` (RVA 0x1D160, `"hq"`); FAIL `0x7000026` (RVA 0x1D3C0, `"hqE"`); TIMEOUT `0x7000027`. |
| Reply to world | OK `"hq"` cmd `0x32` (RVA 0x3A570); FAIL/timeout `"hqE"` cmd `0x33` (RVA 0x3A790). |
| Failure / timeout | NULL request world → abort. Duplicate request → `check register purchase already requested` + FAIL + state 99. FAIL → `register purchase fail, reason:%d`; TIMEOUT → `register purchase timeout`; FAIL to world + state 99. |
| Exact format strings | request `"hqqqqq"`, immediate fail `"hqE"`, OK event `"hq"`, FAIL event `"hqE"`, world OK `"hq"`, world FAIL `"hqE"`. |

### 3.14 CompleteAuctionJob — `analysis/decomp/CompleteAuctionJob.cpp.c`

| Aspect | Detail |
|---|---|
| Purpose | Multi-phase orchestration after an auction ends: report success to the market dealer, remove the pawn via the cache, register the delivery post via the post office, then finish with the dealer. State field at `param_1+0x131` is the remove-pawn retry flag; `+0x98c` is the register-post retry flag. |
| Request command | event `0x9000001` (handler `FUN_7ff7c8f92bc0` RVA 0x12BC0; job RVA 0xF840). No 0xa00000xx wire command; this arrives from the market-agent channel. |
| Request fields | `"hiqccqcqqhqhqsssQQqihqs"`, decomposed with `startIndex = 2` (leading `hi` header) through `FUN_7ff7c8fc1320` (RVA 0x41320), 21 fields. Logged names in order: `q` delivery-id, `c` post-type, `c` delivery-reason, `q` sale-id, `c` service-world-type, `q` pawn-id, `q` pawn-service-id, `h` pawn-owner-wid, `q` pawn-owner-pcdbid, `h` recipient-wid, `q` recipient-pcdbid, `s` recipient-name, `s` post-title, `s` post-message; trailing `Q Q q i h q s` are not named in the strings. Data copied into the job at RVA 0x12A50. |
| Reply commands | Phase 2 (report success): OK `0x7000028` (RVA 0x1D640, `"hq"`), FAIL `0x7000029` (RVA 0x1D8A0, `"hqE"`), TIMEOUT `0x700002a`. Phase 4/6 dealer steps: OK/FAIL pairs `0x700002b`/`0x700002c`, `0x700002e`/`0x700002f`, `0x7000031`/`0x7000032`, `0x7000034`/`0x7000035`, `0x7000037`/`0x7000038` (all `"hq"` / `"hqE"`; handlers RVA 0x1E000 onward). Timeouts for the last three phases are generated internally as `0x7000033`, `0x7000036`, `0x7000039` (no wire packet). |
| Reply to world | This job does not send the 0x0e…0x33 service replies; it sends outbound requests to marketdealer (`FUN_7ff7c8f96000` RVA 0x16000 fmt `"hqq"` cmd 0x34; `FUN_7ff7c8f96460` RVA 0x16460 fmt `"hqq"` cmd 0x3a; `FUN_7ff7c8f96230` RVA 0x16230 cmd 0x37; `FUN_7ff7c8f96690` RVA 0x16690 cmd 0x3d; `FUN_7ff7c8f968c0` RVA 0x168C0 fmt `"hqqq"` cmd 0x40; `FUN_7ff7c8f96b00` RVA 0x16B00 fmt `"hqq"` cmd 0x43), to cache (`FUN_7ff7c8f8aea0` RVA 0xAEA0, CacheGateChannel `"hhhqhqqcq"` cmd 0x40a), to post office (PostOfficeChannel `"hhhhhQ"` cmd 1, RVA 0x2B380), and two list sends `"hqhqQQqc"` cmd 4 (RVA 0x17000) / `"hqhqCQqq;"` cmd 0x49 (RVA 0x178E0). |
| Failure / timeout | Every phase follows the same pattern: send failure → `send fail, to:...` and state 99; OK event → log `... ok` and advance to the next state; FAIL event → log `... fail, reason:%d` (or `remove pawn fail, fail-type:%s, reason:%d`, `register post fail, receipt-id, reason`) and state 99; NULL event → log `... timeout` and state 99. `remove pawn already tried` / `register post already tried` guard against re-sending (RVA 0x10290 / 0x11470). |
| Exact format strings | request `"hiqccqcqqhqhqsssQQqihqs"` (start 2); phase replies `"hq"` / `"hqE"` (OK events 0x7000028…0x7000038, timeout events internal); outbound `"hqq"` (0x34/0x37/0x3a/0x3d/0x43), `"hqqq"` (0x40), `"hhhqhqqcq"` (0x40a), `"hhhhhQ"` (1), `"hqhqQQqc"` (4), `"hqhqCq;"` (0xa), `"hqhqCQqq;"` (0x49). |

---

## 4. Cross-cutting observations

* All 13 simple jobs have the *same* request format on both sides of the agent:
  the world handler decomposes it (e.g. RVA 0x26180, `"hqqq"`) and the dealer-channel
  helper composes it with the identical string (e.g. RVA 0x14AC0, `"hqqq"`). The
  job itself never touches the format engine; it only reads already-decomposed
  fields out of the event payload at `param_2+0x10` onward.
* The `h` field is always the wire command (`0x0d`…`0x31`), so logs printing
  `cmd:%d` use the first `h` of the body, not the 0xa00000xx event id.
* The `q` field immediately after `h` is the game transaction id (`game-tid`);
  every job stores it in the event payload and uses it to correlate the dealer's
  reply (`FUN_7ff7c8f83d20(..., local_res18)` in the reply handlers).
* In every FAIL reply the `E` field is the failure reason; the job copies it into
  its transaction log (`reason=%d`) and into the world's `hqE` reply.
* TIMEOUT is never a wire packet: it is generated by the job's own timer when the
  waiting-state handler is entered with a NULL event, and it reuses the FAIL
  compose path (`hqE`, wire cmd `request+2`).
* All compose calls that can fail log `send fail, compose fail, cmd:%d` in the
  channel modules (e.g. MarketDealerChannel RVA 0x13CA0, WorldChannel RVA 0x372F0).
