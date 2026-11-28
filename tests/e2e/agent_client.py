"""Differential client for the MarketAgent world port.

Sends the world hello (cmd 1) and a small set of market service requests to a
market agent, printing the raw replies in hex so two daemons can be compared.

Usage: python agent_client.py <port> <scenario>
  scenarios: hello | lowest | searchfail | invalidhello
"""
import socket
import struct
import sys
import time

def packet(cmd, body=b""):
    payload = struct.pack("<H", cmd) + body
    return struct.pack("<H", len(payload) + 2) + payload


def recv_packet(s, timeout=3.0):
    s.settimeout(timeout)
    head = s.recv(4)
    if len(head) < 4:
        return None
    size, cmd = struct.unpack("<HH", head)
    body = b""
    while len(body) < size - 4:
        chunk = s.recv(size - 4 - len(body))
        if not chunk:
            break
        body += chunk
    return cmd, body


def main():
    port = int(sys.argv[1])
    scenario = sys.argv[2] if len(sys.argv) > 2 else "hello"
    s = socket.create_connection(("127.0.0.1", port), timeout=3)

    ip = struct.unpack("<I", socket.inet_aton("172.17.86.194"))[0]
    if scenario == "versionfail":
        hello = packet(1, struct.pack("<HHHIH", 19, 10, 7801, ip, 20100))
    elif scenario == "invalidhello":
        hello = packet(1, struct.pack("<HHHIH", 20, 10, 7801,
                                      struct.unpack("<I", socket.inet_aton("10.0.2.15"))[0], 20100))
    else:
        hello = packet(1, struct.pack("<HHHIH", 20, 10, 7801, ip, 20100))
    s.sendall(hello)
    reply = recv_packet(s)
    print("hello reply:", reply[0], reply[1].hex() if reply else None)
    if scenario == "hello":
        s.close()
        return

    if scenario in ("lowest", "lowestok"):
        # game-tid (q) + item-data-id (i)
        item = 7777 if scenario == "lowestok" else 4774
        s.sendall(packet(0x3D, struct.pack("<QI", 0x1234, item)))
        print("lowest reply:", recv_packet(s))
    elif scenario in ("searchfail", "searchok"):
        # account id (16B), pcid (q), four u8 search types, dataId (i), three prices (q)
        if scenario == "searchok":
            body = b"\x01" * 16 + struct.pack("<QBBBBIQQQ", 123, 1, 1, 1, 2, 7777, 0, 0, 0)
        else:
            body = b"\x01" * 16 + struct.pack("<QBBBBIQQQ", 123, 0, 0, 0, 0, 0, 0, 0, 0)
        s.sendall(packet(52, body))
        print("search reply:", recv_packet(s))
    elif scenario == "searchfail_old":
        # account id (16B), pcid (q), four u8 search types, dataId (i), three prices (q)
        body = b"\x01" * 16 + struct.pack("<QBBBBIQQQ", 123, 0, 0, 0, 0, 0, 0, 0, 0)
        s.sendall(packet(52, body))
        print("search reply:", recv_packet(s))
    elif scenario == "invalidhello":
        pass
    s.close()


if __name__ == "__main__":
    main()
