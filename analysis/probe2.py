import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pe_image
im = pe_image.Image()
b = im.data
# on-disk .pdata rva
for lo, hi in [(0x98000, 0x98000+0x42d8), (0x5200e0, 0x5200e0+0x46e0)]:
    roots = []
    for i in range((hi-lo)//12):
        a,e,u = struct.unpack_from("<III", b, lo+i*12)
        if 0x1000 <= a < e <= 0x5b272 and not (b[u] >> 3) & 4:
            roots.append((a,e,u))
    print(hex(lo), "roots", len(roots), "first", [(hex(a),hex(e)) for a,e,u in roots[:5]])
print("image base in dump", hex(im.base))
print("at 0x1000", b[0x1000:0x1010].hex())
print("num addr2imp", len(im.addr2imp))
