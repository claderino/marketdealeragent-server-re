"""Normalize and compare the original and reconstruction startup logs."""
import glob
import os
import re
import sys

ROOT = r"C:\serverside_re\marketdealeragent\tests"


def latest(tag):
    files = glob.glob(os.path.join(ROOT, tag + "_run", "log", "*.log"))
    return max(files, key=os.path.getmtime) if files else None


def norm(line, tag):
    line = re.sub(r"^\d{4}/\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+,", "", line)
    line = line.replace(ROOT + "\\" + tag + "_run", "<RUN>")
    line = re.sub(r"0x[0-9A-Fa-f]{8,}", "<ADDR>", line)
    line = re.sub(r"\b[0-9A-Fa-f]{16}\b", "<ID64>", line)
    line = re.sub(r"loading time: \d+", "loading time: <TIME>", line)
    line = re.sub(r"port:\d{4,5}", "port:<PORT>", line)
    line = re.sub(r"addr:\([^)]*\)", "addr:<ADDR>", line)
    line = re.sub(r"world #\d+", "world #<WID>", line)
    # Test ports intentionally differ between the two isolated runs.
    line = re.sub(r"(internal-port|manage-port|world-port) : \d+", r"\1 : <PORT>", line)
    line = re.sub(r"session:\d+", "session:<SID>", line)
    return line.strip()


def main():
    a, b = latest("orig"), latest("our")
    print("orig:", a)
    print("our :", b)
    la = [norm(x, "orig") for x in open(a, encoding="utf-8", errors="replace")]
    lb = [norm(x, "our") for x in open(b, encoding="utf-8", errors="replace")]
    n = max(len(la), len(lb))
    diff = 0
    for i in range(n):
        x = la[i] if i < len(la) else "<EOF>"
        y = lb[i] if i < len(lb) else "<EOF>"
        if x != y:
            diff += 1
            if diff <= 40:
                print(f"LINE {i+1}:\n  ORIG: {x}\n  OUR : {y}")
    print(f"total lines orig={len(la)} our={len(lb)} differences={diff}")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
