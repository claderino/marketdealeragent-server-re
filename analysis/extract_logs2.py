import re, os

base = r'C:\serverside_re\marketreaderagent\analysis\decomp'
files = ['MarketServicePacketHandler.cpp.c',
         'MarketSearchServicePacketHandler.cpp.c',
         'MarketAgentPacketHandler.cpp.c',
         'ProxyChannel.cpp.c']

lvlname = {'0':'error','1':'debug','2':'trace','3':'notice'}

for fn in files:
    print('==== ' + fn + ' ====')
    txt = open(os.path.join(base, fn), encoding='utf-8', errors='replace').read()
    lines = txt.splitlines()
    # map char offset to function header
    starts = []
    pos = 0
    for l in lines:
        m = re.match(r'// ===== (sub_\S+\s+FUN_\S+\s+size=\d+)', l)
        if m:
            starts.append((pos, m.group(1)))
        pos += len(l) + 1
    def fnfor(off):
        cur = ''
        for s, name in starts:
            if s <= off:
                cur = name
            else:
                break
        return cur
    for m in re.finditer(r'FUN_7ff7c8f(?:c3dd0|3160)\(', txt):
        off = m.start()
        i = m.end()
        depth = 1
        while i < len(txt) and depth:
            if txt[i] == '(': depth += 1
            elif txt[i] == ')': depth -= 1
            i += 1
        call = txt[off:i]
        args = call[m.end()-off:-1]
        # split top-level commas
        parts, d, last, q = [], 0, 0, False
        for k, ch in enumerate(args):
            if ch == '"' and (k == 0 or args[k-1] != '\\'): q = not q
            if not q:
                if ch == '(' : d += 1
                elif ch == ')': d -= 1
                elif ch == ',' and d == 0:
                    parts.append(args[last:k]); last = k+1
        parts.append(args[last:])
        parts = [p.strip() for p in parts]
        lvl = parts[0] if parts else '?'
        filem = re.search(r'L"([^"]+)"', parts[1] if len(parts)>1 else '')
        fname = filem.group(1) if filem else ''
        lineno = parts[2] if len(parts)>2 else '?'
        fmtm = re.search(r'L"([^"]+)"', parts[3] if len(parts)>3 else '')
        fmt = fmtm.group(1) if fmtm else ''
        lineno_dec = lineno if lineno.startswith('0x') else str(int(lineno) if lineno.isdigit() else lineno)
        ln = str(int(lineno,16)) if lineno.startswith('0x') else lineno
        line_no = lines[:txt[:off].count('\n')].__len__() + 1
        print(f'{line_no:5d} | {fnfor(off):34s} | lvl={lvl}({lvlname.get(lvl,"?"):5s}) | {fname}:{ln:4s} | {fmt[:125]}')
