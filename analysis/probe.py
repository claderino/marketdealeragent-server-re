import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pe_image
im = pe_image.Image()
print("base", hex(im.base), "size", hex(im.size))
ks = sorted(im.iat)
runs = []
s = p = ks[0]
dll = im.iat[s].split("!")[0]
for k in ks[1:]:
    d = im.iat[k].split("!")[0]
    if k != p + 8 or d != dll:
        runs.append((s, p, dll))
        s = k
        dll = d
    p = k
runs.append((s, p, dll))
for a, b, d in runs:
    print(hex(a), hex(b), d, im.iat[a], "..", im.iat[b])
print("num runs", len(runs))
print("num iat", len(ks))
# look at PE header info from disk
import pefile
pe = pefile.PE(pe_image.PACKED_EXE, fast_load=True)
print("ImageBase", hex(pe.OPTIONAL_HEADER.ImageBase), "Entry", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for sec in pe.sections:
    print(sec.Name, hex(sec.VirtualAddress), hex(sec.Misc_VirtualSize), hex(sec.SizeOfRawData), hex(sec.PointerToRawData))
# entry point of dump
d3 = im.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
print("pdata", hex(d3.VirtualAddress), hex(d3.Size), "entries", d3.Size // 12)
b = min(struct.unpack_from("<III", im.data, d3.VirtualAddress + i*12)[0] for i in range(d3.Size//12))
print("min pdata begin", hex(b))
