import re, os
p = r'C:\serverside_re\marketreaderagent\analysis\decomp\WorldChannel.cpp.c'
txt = open(p, encoding='utf-8', errors='replace').read()
for m in re.finditer(r'FUN_7ff7c8fc3dd0\(1,L"Source\\\\WorldChannel\.cpp",([^,]+)', txt):
    ln = m.group(1).strip()
    print(ln, '=> dec', int(ln, 16) if ln.startswith('0x') else ln)
