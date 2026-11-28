import re, os

base = r'C:\serverside_re\marketreaderagent\analysis\decomp'
files = ['MarketServicePacketHandler.cpp.c',
         'MarketSearchServicePacketHandler.cpp.c',
         'MarketAgentPacketHandler.cpp.c',
         'ProxyChannel.cpp.c',
         'WorldChannel.cpp.c']

for fn in files:
    print('==== ' + fn + ' ====')
    txt = open(os.path.join(base, fn), encoding='utf-8', errors='replace').read().splitlines()
    cur = ''
    for i, l in enumerate(txt):
        m = re.match(r'// ===== (sub_\S+\s+FUN_\S+\s+size=\d+)', l)
        if m:
            cur = m.group(1)
        if 'FUN_7ff7c8fc3dd0(' in l or 'FUN_7ff7c8fc3160(' in l:
            s = l.strip()
            mm = re.search(r'FUN_7ff7c8f(?:c3dd0|3160)\(([^,]*)', s)
            lvl = mm.group(1).strip() if mm else '?'
            fm = re.search(r'L"([^"]+)"', s)
            f = fm.group(1) if fm else ''
            lm = re.search(r',(0x[0-9a-f]+|\d+),L"', s)
            ln = lm.group(1) if lm else '?'
            print(f'{i+1:5d} | {cur:38s} | lvl={lvl:2s} | line={ln:5s} | {f[:110]}')
