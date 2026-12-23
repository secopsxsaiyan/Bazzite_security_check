#!/usr/bin/python3 -I
"""Firewall harness listeners: answer "ok" on TCP and UDP, IPv4 and IPv6.

Run inside the harness network namespace only (tests/fw/harness.sh):

    python3 -I srv.py READYFILE PORT...

Every port gets four sockets: TCP and UDP on 0.0.0.0, and TCP and UDP on
"::" with IPV6_V6ONLY, so the two families are separate listeners. A TCP
client gets "ok\\n" at once and then one "ok\\n" for every line it sends
(case C1 keeps a flow open and sends again). A UDP datagram gets "ok\\n"
back to its sender. READYFILE is written once every socket is bound.
Standard library only; it exits on SIGTERM.
"""

import os
import selectors
import signal
import socket
import sys


def bind_all(ports):
    socks = []
    for port in ports:
        for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                s = socket.socket(fam, typ)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((addr, port))
                if typ == socket.SOCK_STREAM:
                    s.listen(64)
                s.setblocking(False)
                socks.append(s)
    return socks


def main(argv):
    if len(argv) < 3:
        print("usage: srv.py READYFILE PORT...", file=sys.stderr)
        return 2
    ready = argv[1]
    ports = [int(p) for p in argv[2:]]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    sel = selectors.DefaultSelector()
    for s in bind_all(ports):
        sel.register(s, selectors.EVENT_READ, "listen" if s.type == socket.SOCK_STREAM else "udp")
    with open(ready, "w", encoding="ascii") as f:
        f.write(str(os.getpid()) + "\n")
    while True:
        for key, _ in sel.select():
            s = key.fileobj
            try:
                if key.data == "listen":
                    conn, _addr = s.accept()
                    conn.setblocking(False)
                    conn.send(b"ok\n")
                    sel.register(conn, selectors.EVENT_READ, "conn")
                elif key.data == "conn":
                    data = s.recv(4096)
                    if not data:
                        sel.unregister(s)
                        s.close()
                    else:
                        s.send(b"ok\n" * data.count(b"\n") or b"ok\n")
                else:
                    _data, addr = s.recvfrom(4096)
                    s.sendto(b"ok\n", addr)
            except OSError:
                if key.data == "conn":
                    try:
                        sel.unregister(s)
                    except (KeyError, ValueError):
                        pass
                    s.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
