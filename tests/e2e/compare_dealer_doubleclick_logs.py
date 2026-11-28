"""Normalize/compare the dealer 2-minute idle logs (original vs reconstruction)."""
import difflib
import re
import sys

PORTS = r"\b(23600|23700|23601|23701|33600|33700)\b"


def normalise(path):
    out = []
    for line in open(path, encoding="utf-8", errors="replace").read().splitlines():
        s = re.sub(r"^\d{4}/\d\d/\d\d-\d\d:\d\d:\d\d\.\d{3}", "<TS>", line)
        s = re.sub(r"\b[0-9A-Fa-f]{16}\b", "<HEX64>", s)
        s = re.sub(r"\b0000[0-9A-Fa-f]{12}\b", "<PTR>", s)
        s = re.sub(r"\b00007FF[0-9A-Fa-f]{9,}\b", "<PTR>", s)
        s = re.sub(r"\b000002[0-9A-Fa-f]{10,}\b", "<PTR>", s)
        s = re.sub(r"\b000001[0-9A-Fa-f]{10,}\b", "<PTR>", s)
        s = re.sub(PORTS, "<PORT>", s)
        s = re.sub(r"addr:\(127\.0\.0\.1:\d+\)", "addr:(127.0.0.1:<PORT>)", s)
        s = s.replace("tests\\orig_run", "tests\\<RUN>").replace("tests\\our_run", "tests\\<RUN>")
        s = re.sub(r"loading time: \d+", "loading time: <MS>", s)
        s = re.sub(r"initial job-id seed value: 0x[0-9A-F]+", "initial job-id seed value: 0x<SEED>", s)
        s = re.sub(r"event object handle failed, id: \d+", "event object handle failed, id: <WORKER>", s)
        s = re.sub(r"packet-handler-list:[0-9A-Fa-f]+", "packet-handler-list:<PTR>", s)
        s = re.sub(r"require:\d+,", "require:<GARBAGE>,", s)
        out.append(s)
    return out


a = normalise(sys.argv[1])
b = normalise(sys.argv[2])
print("original lines", len(a), "ours lines", len(b))
same = a == b
print("normalized logs identical:", same)
if not same:
    for line in list(difflib.unified_diff(a, b, "original", "ours", lineterm=""))[:100]:
        print(line)
