"""Differential world client for dealer-mode MarketAgent.

Usage: python dealer_client.py <port> <scenario>
Scenarios: hello | versionfail | ipfail | portfail | unknownwid |
           malformed13 | job13 | job16 | job22 | job49
"""
import socket
import struct
import sys

WID = 7801
IP_INT = struct.unpack("<I", socket.inet_aton("172.17.86.194"))[0]
PORT = 20100
GAME_TID = 0x1234


def packet(cmd, body=b""):
    payload = struct.pack("<H", cmd) + body
    return struct.pack("<H", len(payload) + 2) + payload


def sstr(text):
    # The original 's' field prefix is a UTF-16 character count, not bytes.
    raw = text.encode("utf-16le")
    return struct.pack("<H", len(text)) + raw


def recv_packet(s, timeout=6.0):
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


def job_body(cmd, fail=False):
    """Build a valid world->agent request body for the selected job command."""
    tid = struct.pack("<Q", GAME_TID)
    if cmd == 13:   # hqQhqossqii
        return (tid + struct.pack("<B", 1) + struct.pack("<H", 770) +
                struct.pack("<Q", 0x0B0A090807060504) + b"\x01" * 16 +
                sstr("World") + sstr("Seller") + struct.pack("<Q", 1000) +
                struct.pack("<ii", 3, 4))
    if cmd == 16:   # hqqq
        sale = (0xE0 + fail) if fail else 0xAAAABBBBCCCCDDDD
        return tid + struct.pack("<QQ", sale, 0x1122334455667788)
    if cmd == 22:   # hqqqq
        return tid + struct.pack("<QQQ", 0x1111, 0x2222, 5000)
    if cmd == 49:   # hqqqqq
        return tid + struct.pack("<QQQQ", 0x1111, 0x2222, 0x3333, 0x4444)
    return tid + b"\x00" * 16


def main():
    port = int(sys.argv[1])
    scenario = sys.argv[2] if len(sys.argv) > 2 else "hello"
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    if scenario == "versionfail":
        hello = packet(1, struct.pack("<HHHIH", 19, 10, WID, IP_INT, PORT))
    elif scenario == "ipfail":
        hello = packet(1, struct.pack("<HHHIH", 20, 10, WID,
                                      struct.unpack("<I", socket.inet_aton("10.0.2.15"))[0], PORT))
    elif scenario == "portfail":
        hello = packet(1, struct.pack("<HHHIH", 20, 10, WID, IP_INT, 20199))
    elif scenario == "unknownwid":
        hello = packet(1, struct.pack("<HHHIH", 20, 10, 9999, IP_INT, PORT))
    else:
        hello = packet(1, struct.pack("<HHHIH", 20, 10, WID, IP_INT, PORT))
    s.sendall(hello)
    reply = recv_packet(s)
    print("hello:", reply[0], reply[1].hex() if reply else None)
    if scenario == "hello" or scenario.endswith("fail") or scenario == "unknownwid":
        s.close()
        return

    fail_reason = 0
    if scenario.startswith("r") and scenario[1:].isdigit():
        fail_reason = int(scenario[1:]) + 1  # r0 -> dealer reason 1
        cmd = 16
    else:
        cmd = 13 if scenario == "malformed13" else int(scenario[3:])
    body = (b"\x01\x02" if scenario == "malformed13"
            else job_body(cmd, fail=fail_reason))
    s.sendall(packet(cmd, body))
    try:
        reply = recv_packet(s, 6.0)
        print("job:", reply[0], reply[1].hex() if reply else None)
    except Exception as exc:
        print("job: TIMEOUT/ERROR", type(exc).__name__)
    s.close()


if __name__ == "__main__":
    main()
