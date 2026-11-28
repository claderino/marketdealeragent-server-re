# Double-click (no arguments) — 2-minute comparison

## Method

Both EXEs were launched with **no command-line arguments** from private test directories
(`tests/orig_run`, `tests/our_run`) with a real visible console (`Start-Process` without
`-WindowStyle Hidden`), both with `service-mode=1` and the fake peers alive on the private
ports 21310/21510/21610. Each was left running for 125 seconds, then its top-level window
was captured with `PrintWindow(PW_RENDERFULLCONTENT)` and the process was stopped by its
private PID. Production port 20600 / PID 26504 was never touched.

* Harness: `tests/e2e/doubleclick.ps1`
* Log comparison: `tests/e2e/compare_dealer_doubleclick_logs.py`
* Window comparison: `tests/e2e/compare_windows.py`
* Logs: `tests/e2e/dc_orig.log`, `tests/e2e/dc_our.log`
* Captures: `tests/e2e/dc_window_orig_start.png`, `dc_window_orig.png`,
  `dc_window_our_start.png`, `dc_window_our.png`

## Log output

```
original lines 109 ours lines 109
normalized logs identical: True
```

After normalising wall-clock timestamps, pointers/session ids, the test port numbers,
the config directory, the job-id seed, loading time and worker-thread id, the 2-minute
logs are **line-for-line identical** (109 records each). They contain the transaction-log
notice, config `PrintAll`, job-id seed, 14 object-pool records, world-list registration,
the three peer connect/hello sequences and the `Daemon.cpp,530 start` record. Debug/trace
records are in the file only in both. The only raw differences are the expected wall-clock
timestamps, PIDs, addresses and the `orig_run`/`our_run` path names.

## Window appearance

| Property | Original | Reconstruction |
|---|---|---|
| Window title | `Blade&Soul Market Dealer Agent 0.0.210.380` | identical |
| Window size / class | 1024×480 `BnS Console` | identical |
| Log text | blue monospace, notice-level records in the same order and wording | identical content, timestamps differ |
| Controls | `scroll(a) / Clear / ERROR / DEBUG / TRACE / reverse`, `Setting / Save / Reload / Shutdown`, `RUNNING` | identical controls and captions |

Quantitative image comparison (`compare_windows.py`, 2-minute captures):

```
sizes (1024, 480) (1024, 480)
different pixels: 177264 / 491520 = 36.1%   (dominated by wall-clock timestamps)
different pixels in log region (y 30..320): 70108
control region diff: 107156 / 163840 = 65.4%
orig blue rows start y=33, ours y=37
```

So the window is **functionally and structurally the same, but not pixel-identical**:
the rebuilt `bsConsole_sv64.dll` paints the control strip white with tighter spacing
(orig: grey bands/separators) and the log view first row is ~4 px lower. This is the
same documented cosmetic limitation as in the reader sibling; the original vendor DLL
cannot be used with the rebuilt framework (ABI/vtable mismatch).

## Verdict

* **Logs after 2 minutes: identical** (normalized; 109/109 lines).
* **Window after 2 minutes: same title, size, controls and log content; cosmetic
  control-strip/text-offset differences only**, caused by the required rebuilt console DLL.
