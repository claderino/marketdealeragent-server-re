import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_image import Image
im = Image()
base = im.base
def ws(p):
    if not p:
        return None
    return im.cstr_w(p - base)
for rva in range(0x954d8, 0x95aa0, 0x28):
    namep, typ, flags, defp, descp, off = struct.unpack_from("<QiiQQq", im.data, rva)
    print("%05X off=%5d type=%d flags=%d name=%-24r default=%-10r desc=%r" % (
        rva, off, typ, flags, ws(namep), ws(defp), ws(descp)))
