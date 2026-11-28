"""Fake market dealer/postoffice/cachegate peers for isolated dealer-mode tests.

Listens on 21310 (dealer), 21510 (postoffice), 21610 (cachegate), accepts the
agent's outgoing connections, answers the cmd=1 hello with cmd=2, and for
dealer transaction jobs answers cmd N with cmd N+1 carrying the same body.

Usage: python fake_peers.py <output-log>
"""
import socket
import struct
import sys
import threading

PORTS = {21310: "dealer", 21510: "postoffice", 21610: "cachegate"}
OUT = sys.argv[1]
_lock = threading.Lock()


def log(line):
    with _lock:
        with open(OUT, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def handle(port, conn, addr):
    log(f"{port} connect {addr[1]}")
    conn.settimeout(30.0)
    data = b""
    try:
        while True:
            try:
                chunk = conn.recv(8192)
            except socket.timeout:
                continue
            if not chunk:
                break
            data += chunk
            off = 0
            while off + 4 <= len(data):
                size, cmd = struct.unpack_from("<HH", data, off)
                if size < 4 or off + size > len(data):
                    break
                body = data[off + 4:off + size]
                log(f"{port} recv cmd={cmd} body={body.hex()}")
                if cmd == 1:
                    conn.sendall(struct.pack("<HH", 4, 2))
                elif port == 21310 and 13 <= cmd <= 49 and (cmd - 13) % 3 == 0:
                    if len(body) > 8 and 0xE0 <= body[8] <= 0xEF:  # failure marker
                        rbody = body[:8] + struct.pack("<H", body[8] - 0xE0)
                        conn.sendall(struct.pack("<HH", 4 + len(rbody), cmd + 2) + rbody)
                    else:
                        conn.sendall(struct.pack("<HH", 4 + len(body), cmd + 1) + body)
                off += size
            data = data[off:]
    except Exception as exc:
        log(f"{port} error {exc}")
    conn.close()
    log(f"{port} close")


def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle, args=(port, conn, addr), daemon=True).start()


if __name__ == "__main__":
    for p in PORTS:
        threading.Thread(target=serve, args=(p,), daemon=True).start()
    log("ready")
    threading.Event().wait()
