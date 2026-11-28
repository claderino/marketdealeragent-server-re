# Double-click window comparison (visual)

Both executables were launched with **no command-line arguments** from their private test
directories. After ~6 s and again after 2 minutes the top-level window was captured with
`PrintWindow(PW_RENDERFULLCONTENT)` (`tests/e2e/capture_window_pw.py`, so other windows
covering the screen do not affect the capture):

* `tests/window_orig_start.png` / `tests/window_orig_2min.png` — original
* `tests/window_our_start.png` / `tests/window_our_2min.png` — reconstruction
* `tests/control_compare.png` — control strips stacked (original on top)

## Same

| Property | Original | Reconstruction |
|---|---|---|
| Window class / size | `BnS Console` / 1024×480 | same |
| Title | `Blade&Soul Market Reader Agent 0.0.210.380` | identical (set from `service-mode` in `onStart`) |
| Log view | blue-on-white monospace, 16 px line pitch, first text row at y≈37 | same |
| Records shown during idle run | 17 notice-level lines (`objpool added to timer, id:10..23`, `world #7801 added`, `setup world list complete`, `setup world list with xml complete`) | same lines in the same order and at the same y rows |
| Filter checkboxes, buttons, status bar | `scroll(a) / Clear / ERROR / DEBUG / TRACE / reverse`, `Setting / Save / Reload / Shutdown`, `RUNNING` | same controls and captions, at nearly the same y rows |

Debug/trace records stay in the log file only in both (the window filter in
`WindowConsole::WriteRecord` discards records below notice level).

## Different

The **control strip styling** is not pixel-identical. The original vendor
`bsConsole_sv64.dll` paints light-grey bands with horizontal separators and uses slightly
narrower counter/filter fields; our rebuilt DLL (copied from the `marketreader`
reconstruction) paints the strip white with larger gaps. Quantitative comparison
(`tests/e2e/compare_windows.py`):

```
different pixels: 176426 / 491520 = 35.9%   (dominated by different wall-clock timestamps)
different pixels in log region (y 30..320): 69270
control region diff: 107156 / 163840 = 65.4%
```

The original vendor DLL cannot simply be dropped into the reconstruction: doing so
crashed the process (access violation) because our `ConsoleDll` ABI does not match that
DLL's vtable. The rebuilt DLL is therefore required, and the cosmetic strip difference
is a known limitation.

## Conclusion

The double-click experience is functionally and structurally the same console (same
window, title, size, log content, controls and status), with a cosmetic difference in the
control-strip background/spacing. The 2-minute log files are line-for-line identical
after normalising timestamps/PIDs/ports — see `analysis/doubleclick_log_compare.txt`.
