# serverside_re / marketdealeragent

Feature-equivalent C++17 reconstruction of `D:\service\MarketDealerAgent\bin\MarketAgent.exe`
(Blade&Soul Market Dealer Agent 0.0.210.380).

The dealer and reader installs use the **same** packed EXE (SHA256 `99265E35…06DD8B4`);
the mode is selected by `service-mode` in `marketagent.config.xml` (`1` = dealer, `2` = reader).
This reconstruction was derived from the identical-binary sibling
`C:\serverside_re\marketreaderagent` and corrected for dealer-mode behaviour found by
differential testing against the original.

* `MarketAgent/` — source + `build.bat` (MSVC x64).
* `bsConsole_sv64/` — rebuilt window-console DLL source + `build.bat`.
* `release/` — finished `MarketAgent.exe`, DLLs, byte-identical production config and world list.
* `analysis/` — Ghidra decompilation, RE notes and verification records.
* `tests/e2e/` — isolated differential harness (`run_differential.ps1`, fake peers, world client).

See `SUMMARY.md` for the full report, `analysis/verification.md` for evidence and
`SUGGESTIONS.md` for dealer-specific RE lessons.

## Build

```
cd C:\serverside_re\marketdealeragent\MarketAgent
build.bat
```

Copy `build\MarketAgent.exe` to `release\MarketAgent.exe` to refresh the deliverable.

## Run

From the `release\` folder with the shipped production config: `MarketAgent.exe`.
Never run the test harness on production ports/DBs; it only uses 21310/21510/21610 and
23600/23700 with fake peers and a private config.

```
C:\serverside_re\marketdealeragent\tests\e2e\run_differential.ps1
```
