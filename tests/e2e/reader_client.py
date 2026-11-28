"""Raw client for the test MarketReaderDaemon (agent-facing port)."""
import socket, struct, sys

port = int(sys.argv[1])
item = int(sys.argv[2]) if len(sys.argv) > 2 else 7777
s = socket.create_connection(("127.0.0.1", port), 3)
s.sendall(struct.pack("<HHHHH", 10, 1, 11, 10, 11031))
print("hello:", s.recv(4).hex())
body = struct.pack("<QHQ", 1, 7801, 123) + struct.pack("<BBBBIQQQ", 1, 1, 1, 2, item, 0, 0, 0)
s.sendall(struct.pack("<H", len(body) + 4) + struct.pack("<H", 4) + body)
head = s.recv(4)
size, cmd = struct.unpack("<HH", head)
data = b""
while len(data) < size - 4:
    data += s.recv(size - 4 - len(data))
print("reply", cmd, len(data), data.hex())
