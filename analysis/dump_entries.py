import struct
p = r'C:\serverside_re\marketreaderagent\analysis\MarketAgent.unpacked.exe'
d = open(p, 'rb').read()
for off in (0x94518, 0x94530, 0x94548, 0x94980, 0x94998, 0x951f0, 0x95208, 0x95480):
    print(hex(off), ' '.join(hex(x) for x in struct.unpack_from('<6I', d, off)), '| qwords:', ' '.join(hex(x) for x in struct.unpack_from('<3Q', d, off)))
