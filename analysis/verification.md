# Verification — dealer-mode MarketAgent reconstruction

## Build

```
cd C:\serverside_re\marketdealeragent\MarketAgent
.\build.bat
BUILD OK: ...\MarketAgent\build\MarketAgent.exe
```

MSVC 14.44 / C++17 / /O2 /MT, no errors. `bsConsole_sv64\build.bat` also builds the
replacement window-console DLL.

## `--version`

Captured from a private copy of the production EXE and from the reconstruction, both with
`Start-Process -WindowStyle Hidden`: **byte-identical** (SHA256 `E4DE5B01…FEC8E1`), including
`MarketAgent service 0.0.210.380 / PlatformBinary server 0.0.210.359`.

## Isolated dealer-mode startup

Original in `tests\orig_run` (world port 23600), reconstruction in `tests\our_run` (23700),
both `service-mode=1`, `worker-thread=1`, private paths and fake peers on 21310/21510/21610.
`Get-NetTCPConnection -State Listen` showed only the configured world port for each daemon.

* Peer hello packets are byte-identical:
  * cachegate `01 0004 000a 00162b`
  * postoffice `01 000f 0000 000a 00162b 00`
  * marketdealer `01 000e 0008 000a 00162b 01`
* Startup logs (`tests/e2e/compare_startup_logs.py`, normalized for timestamps, addresses,
  paths and the intentional test-port offset) are **identical for the first 116 records**,
  including config `PrintAll`, job-id seed, 14 object pools, world-list registration,
  `CacheGateChannel.cpp,153/89`, `PostOfficeChannel.cpp,47/188`,
  `MarketDealerChannel.cpp,44/210`, packet-pump posts 1–3, `MarketAgent.cpp,458/474/490/500/555/582`,
  `Daemon.cpp,483/484/530`. Later differences are worker-thread ids (`id: 1` vs `id: 15`)
  and the original's own nondeterministic garbage value in one hello-fail log line.

## Differential wire tests

`tests\e2e\run_differential.ps1` with `dealer_client.py` and `fake_peers.py`, 20 scenarios,
run against both daemons. `Compare-Object` on the two result files: **0 differing lines**
(`final_orig_results.txt` / `final_our_results.txt`).

| Scenario | Reply | Match |
|---|---|---|
| hello ok | cmd 2 | yes |
| version mismatch (19) | cmd 3, reason 5 | yes |
| IP mismatch | cmd 3, reason 8 | yes |
| port mismatch | cmd 3, reason 9 | yes |
| unknown wid | cmd 3, reason 6 | yes |
| malformed cmd 13 | no reply (logged decompose fail) | yes |
| job 13 (ReserveSale) | cmd 14 + game-tid + sale-id | yes |
| job 16 (CancelSaleReservation) | cmd 17 + game-tid | yes |
| job 22 (UpdateSalePrice) | cmd 23 + game-tid | yes |
| job 49 (RegisterPurchase) | cmd 50 + game-tid | yes |
| dealer failures 1–10 | cmd 18 + game-tid + reason 1 | yes |

The dealer-bound request bodies (captured in `peers_orig.log` / `peers_our.log`) also match
after normalising the time-based service id: command, service id, then the untouched world
fields.

## Safety

`D:\service\` was read-only. Production dealer on port 20600 (PID 26504) remained listening
throughout. No production DB was contacted; no production port was bound by the test runs.
Test daemons were stopped by their private PIDs after each run.

## Double-click (no-argument) 2-minute run

See `analysis/doubleclick_report.md`: both EXEs launched with no arguments and a visible
console, left 125 s with fake peers; normalized logs are **identical (109/109 lines)**.
The window has the same title (`Blade&Soul Market Dealer Agent 0.0.210.380`), size
(1024×480), controls and log content; only cosmetic control-strip spacing and a ~4 px
text-row offset differ because of the rebuilt console DLL.

## Known limitations

* Per-job C++ state machines are not recreated one-for-one; job requests/replies are handled
  with the original wire transformation via a `PendingJob` map.
* Proxy mode (`proxy-enable=yes`) is parsed but not bound.
* The window console uses the rebuilt DLL; cosmetic control-strip differences are expected
  (documented in the reader sibling's `analysis/window_compare.md`).
