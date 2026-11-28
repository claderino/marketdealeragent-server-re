"""Compare two 2-minute idle logs from the original and reconstructed MarketAgent.

Usage: python compare_doubleclick_logs.py <orig.log> <our.log>
Normalises wall-clock timestamps, PIDs, pointers/session addresses, the test world
port, the config directory and the random job-id seed/loading time.
"""
import re
import sys


def normalise(path):
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    out = []
    for line in lines:
        s = re.sub(r"^\d{4}/\d\d/\d\d-\d\d:\d\d:\d\d\.\d{3}", "<TS>", line)
        s = re.sub(r"\b[0-9A-Fa-f]{16}\b", "<HEX64>", s)   # session ids / seeds
        s = re.sub(r"00000[0-9A-Fa-f]{11,}", "<PTR>", s)   # object pointers
        s = re.sub(r"00007FF[0-9A-Fa-f]{9,}", "<PTR>", s)
        s = re.sub(r"000002[0-9A-Fa-f]{10,}", "<PTR>", s)
        s = re.sub(r"000001[0-9A-Fa-f]{10,}", "<PTR>", s)
        s = re.sub(r"\b22600\b|\b22700\b", "<PORT>", s)
        s = re.sub(r"addr:\(127\.0\.0\.1:\d+\)", "addr:(127.0.0.1:<PORT>)", s)
        s = s.replace("tests\\orig_run", "tests\\<RUN>").replace("tests\\our_run", "tests\\<RUN>")
        s = re.sub(r"loading time: \d+", "loading time: <MS>", s)
        s = re.sub(r"initial job-id seed value: 0x[0-9A-F]+", "initial job-id seed value: 0x<SEED>", s)
        out.append(s)
    return out


a = normalise(sys.argv[1])
b = normalise(sys.argv[2])
print("original lines", len(a), "ours lines", len(b))
same = a == b
print("normalized logs identical:", same)
if not same:
    import difflib
    for line in list(difflib.unified_diff(a, b, "original", "ours", lineterm=""))[:80]:
        print(line)
else:
    for s in a:
        print(s)
