import struct, os
p = r'C:\serverside_re\marketreaderagent\analysis\MarketAgent.unpacked.exe'
d = open(p, 'rb').read()
base = 0x7ff7c8f80000
funcs = {
 0x236a0:'hello',0x23d90:'cmd4',0x241b0:'cmd7',0x24530:'cmd10',0x24b50:'cmd13',
 0x25340:'cmd16',0x257d0:'cmd19',0x25d30:'cmd22',0x26180:'cmd25',0x26590:'cmd28',
 0x26cc0:'cmd31',0x27110:'cmd34',0x27590:'cmd37',0x27a40:'cmd40',0x27e90:'cmd43',
 0x28490:'cmd46',0x28890:'cmd49',0x28cb0:'cmd52',0x29f00:'cmd55',0x2a260:'cmd58',
 0x2a8c0:'cmd61',0x12bc0:'agent_pkt',0x223d0:'search_hello',0x227a0:'search_req',
 0x2c3d0:'proxy_handle',0x2c5c0:'proxy_sendok',0x2cd10:'proxy_sendfail'
}
for rva, name in funcs.items():
    va = base + rva
    pat = struct.pack('<Q', va)
    hits = []
    off = 0
    while True:
        off = d.find(pat, off)
        if off < 0: break
        hits.append(off)
        off += 1
    if hits:
        print(f'{name:14s} RVA={rva:06x} hits: ' + ', '.join(hex(h) for h in hits))
