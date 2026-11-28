"""Capture the top-level window of a process by PID (no-args/double-click run).

Usage: python capture_window.py <pid> <out.png>
"""
import ctypes
import sys
from ctypes import wintypes
from PIL import ImageGrab

user32 = ctypes.windll.user32

class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                ("right", wintypes.LONG), ("bottom", wintypes.LONG)]

pid = int(sys.argv[1])
out = sys.argv[2]
found = []

@ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
def cb(hwnd, _):
    p = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
    if p.value == pid and user32.IsWindowVisible(hwnd):
        n = user32.GetWindowTextLengthW(hwnd)
        if n:
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            found.append((hwnd, buf.value))
    return True

user32.EnumWindows(cb, 0)
if not found:
    print("no visible window for", pid)
    sys.exit(1)
hwnd, title = found[0]
r = RECT()
user32.GetWindowRect(hwnd, ctypes.byref(r))
print("window:", title, (r.left, r.top, r.right, r.bottom))
img = ImageGrab.grab(bbox=(r.left, r.top, r.right, r.bottom), all_screens=True)
img.save(out)
print("saved", out, img.size)
