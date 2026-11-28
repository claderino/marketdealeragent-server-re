import struct
p = r'C:\serverside_re\marketreaderagent\analysis\MarketAgent.unpacked.exe'
d = open(p, 'rb').read()
base = 0x7ff7c8f80000
for start, count, step in [(0x94520,26,0x18),(0x94980,6,0x18),(0x951f0,4,0x18),(0x95480,4,0x18)]:
    print('--- table at', hex(start), '---')
    for i in range(count):
        o = start + i*step
        vals = struct.unpack_from('<QQQ', d, o)
        print(hex(o), 'RVA', hex(o), ' : ', ' '.join(hex(v-base) if base<=v<base+0x200000 else hex(v) for v in vals))
