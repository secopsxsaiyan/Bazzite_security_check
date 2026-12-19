#!/usr/bin/python3 -I
"""Firewall harness prober (standard library only).

Run by tests/fw/harness.sh, as root, inside the "LAN client" network
namespace (or the harness namespace for "host" probes). Never run it on a
real PC: it sends raw frames.

    probe.py batch --lines FILE --out FILE [--iface vp] [--dmac MAC]
                   [--timeout 3] [--no-capture]
    probe.py hold  --src ADDR --dst ADDR --port N --ctl DIR [--timeout 3]

batch reads PROBE lines of a case file (only the part before "->"):

    PROBE SRC[>DST] PROTO PORT [sport=N] [count=N] -> EXPECT

  SRC    a client address (bound), or "host" (unbound; DST required)
  DST    default 198.18.0.1 (IPv4 SRC) or fd00:b5c::1 (IPv6 SRC);
         link-local addresses carry a scope: fe80::1%vp
  PROTO  tcp | udp   connect, expect "ok" from tests/fw/srv.py
         icmp        echo request (PORT is "-")
         nd          IPv6 neighbour solicitation to DST, expect an advert
         syn | ack   IPv4 TCP SYN / bare ACK built by hand and sent as an
                     Ethernet frame to --dmac, so client routing is not
                     involved (case L2 sends to 127.0.0.1 this way)

Every probe of a batch runs in its own thread, at the same time, with a
fresh random source port; count=N repeats it N times one after another.
Each result is classified as:

  ACCEPT            the listener answered (syn: a SYN-ACK came back;
                    ack: a RST came back, so the packet reached the stack)
  REJECT:<how>      rst, port-unreach, admin-prohib, host-prohib,
                    net-prohib, icmp-<type>-<code>, or errno-<name> when
                    no frame was captured
  DROP              no answer before the timeout
  ERROR:<what>      the probe itself failed (bind, bad line, ...)

The reason for a rejection is read from the frames captured on --iface
(AF_PACKET), not from the client errno alone: ECONNREFUSED is both a TCP
RST and an ICMP port-unreachable, and an ICMP error can be rate-limited
into a timeout (report section 4.3).

hold opens one TCP flow, reads "ok", writes CTL/ready, waits for CTL/go,
sends again on the same flow and writes the result class to CTL/result
(case C1: an established flow survives a new block).
"""

import argparse
import errno
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import threading
import time

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
PACKET_OUTGOING = 4
DEFAULT_DST = {4: "198.18.0.1", 6: "fd00:b5c::1"}
ICMP4_NAMES = {3: "port-unreach", 13: "admin-prohib", 10: "host-prohib", 9: "net-prohib"}
ICMP6_NAMES = {4: "port-unreach", 1: "admin-prohib"}


# ---------------------------------------------------------------- parsing


def split_scope(addr):
    if "%" in addr:
        a, scope = addr.split("%", 1)
        return a, scope
    return addr, None


def family_of(addr):
    a, _ = split_scope(addr)
    return ipaddress.ip_address(a).version


def parse_line(line):
    """Parse the left side of a PROBE line. Raises ValueError."""
    body = line.split("->", 1)[0].split()
    if not body or body[0] != "PROBE" or len(body) < 4:
        raise ValueError("not a PROBE line: %r" % line)
    ends, proto, port = body[1], body[2], body[3]
    opts = {}
    for kv in body[4:]:
        k, sep, v = kv.partition("=")
        if not sep or k not in ("sport", "count"):
            raise ValueError("unknown option %r" % kv)
        opts[k] = int(v)
    src, _, dst = ends.partition(">")
    if src == "host":
        if not dst:
            raise ValueError("a host probe needs SRC>DST")
        fam = family_of(dst)
    else:
        fam = family_of(src)
        dst = dst or DEFAULT_DST[fam]
    if proto not in ("tcp", "udp", "icmp", "nd", "syn", "ack"):
        raise ValueError("unknown proto %r" % proto)
    if proto in ("tcp", "udp", "syn", "ack"):
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError("bad port")
    else:
        port = None
    if proto in ("syn", "ack") and (fam != 4 or src == "host"):
        raise ValueError("syn/ack probes are IPv4 from a client address")
    if proto == "nd" and fam != 6:
        raise ValueError("nd probes are IPv6")
    count = opts.get("count", 1)
    if not 1 <= count <= 50:
        raise ValueError("count must be 1-50")
    return {"line": line.strip(), "src": src, "dst": dst, "fam": fam, "proto": proto,
            "port": port, "sport": opts.get("sport"), "count": count}


def packed(addr):
    a, _ = split_scope(addr)
    return ipaddress.ip_address(a).packed


def sockaddr(addr, port, fam):
    a, scope = split_scope(addr)
    if fam == 4:
        return (a, port)
    idx = socket.if_nametoindex(scope) if scope else 0
    return (a, port, 0, idx)


def rand_sport():
    while True:
        p = random.randint(20000, 60999)
        if p != 53:
            return p


# ---------------------------------------------------------------- capture


class Capture:
    """Every frame seen on an interface, with its arrival time."""

    def __init__(self, iface):
        self.frames = []
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.sock.bind((iface, ETH_P_ALL))
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if addr[2] != PACKET_OUTGOING:
                self.frames.append((time.monotonic(), data))

    def close(self):
        time.sleep(0.2)
        self.stop.set()
        self.thread.join(2)
        self.sock.close()


def l4_ports(proto, data):
    if proto in (6, 17) and len(data) >= 4:
        return struct.unpack("!HH", data[:4])
    return None, None


def parse_ip(data):
    """(fam, src, dst, proto, l4bytes) of an IP packet, or None."""
    if len(data) < 20:
        return None
    ver = data[0] >> 4
    if ver == 4:
        ihl = (data[0] & 15) * 4
        return 4, data[12:16], data[16:20], data[9], data[ihl:]
    if ver == 6 and len(data) >= 40:
        return 6, data[8:24], data[24:40], data[6], data[40:]
    return None


def classify_frames(frames, t0, fam, src, dst, proto_num, sport, dport):
    """What came back for one probe: ("ACCEPT"|"REJECT"|None, detail)."""
    s, d = packed(src), packed(dst)
    for ts, frame in frames:
        if ts < t0 or len(frame) < 14:
            continue
        etype = struct.unpack("!H", frame[12:14])[0]
        if etype not in (ETH_P_IP, ETH_P_IPV6):
            continue
        ip = parse_ip(frame[14:])
        if ip is None or ip[0] != fam or ip[1] != d or ip[2] != s:
            continue
        _f, _s, _d, p, l4 = ip
        if p == proto_num == 6 and len(l4) >= 14:
            sp, dp = struct.unpack("!HH", l4[:4])
            flags = l4[13]
            if sp == dport and dp == sport:
                if flags & 0x04:
                    return "REJECT", "rst"
                if flags & 0x12 == 0x12:
                    return "ACCEPT", "syn-ack"
        icmp_err = (p == 1 and fam == 4) or (p == 58 and fam == 6)
        if icmp_err and len(l4) >= 8:
            typ, code = l4[0], l4[1]
            if (fam == 4 and typ != 3) or (fam == 6 and typ != 1):
                continue
            inner = parse_ip(l4[8:])
            if inner is None or inner[1] != s or inner[2] != d or inner[3] != proto_num:
                continue
            isp, idp = l4_ports(inner[3], inner[4])
            if isp is not None and (isp != sport or idp != dport):
                continue
            names = ICMP4_NAMES if fam == 4 else ICMP6_NAMES
            return "REJECT", names.get(code, "icmp-%d-%d" % (typ, code))
    return None, None


# ---------------------------------------------------------------- probes


def errno_class(exc):
    if isinstance(exc, socket.timeout):
        return "DROP", "timeout"
    name = errno.errorcode.get(getattr(exc, "errno", None) or 0, "E?")
    if getattr(exc, "errno", None) in (errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.EACCES,
                                       errno.ENETUNREACH, errno.EPERM, errno.ECONNRESET):
        return "REJECT", "errno-" + name
    return "ERROR", "errno-" + name


def bound_socket(fam, typ, src, sport):
    af = socket.AF_INET if fam == 4 else socket.AF_INET6
    last = None
    for _ in range(8):
        port = sport if sport is not None else rand_sport()
        s = socket.socket(af, typ)
        try:
            if src != "host":
                s.bind(sockaddr(src, port, fam))
            return s, port
        except OSError as e:
            last = e
            s.close()
            if sport is not None:
                break
    raise last


def probe_l4(p, timeout):
    typ = socket.SOCK_STREAM if p["proto"] == "tcp" else socket.SOCK_DGRAM
    s, sport = bound_socket(p["fam"], typ, p["src"], p["sport"])
    t0 = time.monotonic()
    try:
        s.settimeout(timeout)
        s.connect(sockaddr(p["dst"], p["port"], p["fam"]))
        if p["src"] == "host":
            sport = s.getsockname()[1]
        if typ == socket.SOCK_DGRAM:
            s.send(b"hi\n")
        reply = s.recv(64)
        if reply.startswith(b"ok"):
            return {"class": "ACCEPT", "detail": "ok", "sport": sport, "t0": t0}
        return {"class": "ERROR", "detail": "reply %r" % reply[:16], "sport": sport, "t0": t0}
    except OSError as e:
        cls, detail = errno_class(e)
        return {"class": cls, "detail": detail, "sport": sport, "t0": t0}
    finally:
        s.close()


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def probe_icmp(p, timeout):
    fam = p["fam"]
    ident = random.randint(1, 0xFFFF)
    if fam == 4:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + b"bsc-probe"
        pkt = hdr[:2] + struct.pack("!H", checksum(hdr)) + hdr[4:]
    else:
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        pkt = struct.pack("!BBHHH", 128, 0, 0, ident, 1) + b"bsc-probe"
    t0 = time.monotonic()
    try:
        if p["src"] != "host":
            s.bind(sockaddr(p["src"], 0, fam))
        s.sendto(pkt, sockaddr(p["dst"], 0, fam))
        deadline = t0 + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return {"class": "DROP", "detail": "timeout", "t0": t0}
            s.settimeout(left)
            try:
                data = s.recv(2048)
            except socket.timeout:
                return {"class": "DROP", "detail": "timeout", "t0": t0}
            if fam == 4:
                data = data[(data[0] & 15) * 4:]
                ok_t, err_t, names, inner_off = 0, 3, ICMP4_NAMES, 8
            else:
                ok_t, err_t, names, inner_off = 129, 1, ICMP6_NAMES, 8
            if len(data) < 8:
                continue
            if data[0] == ok_t and struct.unpack("!H", data[4:6])[0] == ident:
                return {"class": "ACCEPT", "detail": "echo-reply", "t0": t0}
            if data[0] == err_t:
                inner = parse_ip(data[inner_off:])
                if inner and len(inner[4]) >= 6 and struct.unpack("!H", inner[4][4:6])[0] == ident:
                    return {"class": "REJECT", "detail": names.get(data[1], "icmp-%d-%d" % (data[0], data[1])),
                            "t0": t0}
    except OSError as e:
        cls, detail = errno_class(e)
        return {"class": cls, "detail": detail, "t0": t0}
    finally:
        s.close()


def own_mac(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    try:
        s.bind((iface, ETH_P_IP))
        return s.getsockname()[4][:6]
    finally:
        s.close()


def probe_nd(p, timeout, iface):
    target = packed(p["dst"])
    snm = ipaddress.IPv6Address("ff02::1:ff00:0").packed[:13] + target[13:]
    mac = own_mac(iface)
    pkt = struct.pack("!BBHI", 135, 0, 0, 0) + target + struct.pack("!BB", 1, 1) + mac
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    t0 = time.monotonic()
    try:
        idx = socket.if_nametoindex(iface)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
        s.bind(sockaddr(p["src"], 0, 6))
        s.sendto(pkt, (str(ipaddress.IPv6Address(snm)), 0, 0, idx))
        deadline = t0 + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return {"class": "DROP", "detail": "no advert", "t0": t0}
            s.settimeout(left)
            try:
                data = s.recv(2048)
            except socket.timeout:
                return {"class": "DROP", "detail": "no advert", "t0": t0}
            if len(data) >= 24 and data[0] == 136 and data[8:24] == target:
                return {"class": "ACCEPT", "detail": "advert", "t0": t0}
    except OSError as e:
        cls, detail = errno_class(e)
        return {"class": cls, "detail": detail, "t0": t0}
    finally:
        s.close()


def probe_raw_tcp(p, timeout, iface, dmac, cap):
    """Hand-built IPv4 TCP SYN or bare ACK, sent as a frame to dmac."""
    if not dmac or cap is None:
        return {"class": "ERROR", "detail": "syn/ack need --dmac and capture"}
    sport = p["sport"] if p["sport"] is not None else rand_sport()
    src, dst = packed(p["src"]), packed(p["dst"])
    flags = 0x02 if p["proto"] == "syn" else 0x10
    seq, ack = random.randint(0, 2**32 - 1), (random.randint(1, 2**32 - 1) if flags == 0x10 else 0)
    tcp = struct.pack("!HHIIBBHHH", sport, p["port"], seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), random.randint(0, 0xFFFF), 0x4000,
                      64, 6, 0, src, dst)
    iph = iph[:10] + struct.pack("!H", checksum(iph)) + iph[12:]
    frame = bytes.fromhex(dmac.replace(":", "")) + own_mac(iface) + struct.pack("!H", ETH_P_IP) + iph + tcp
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    t0 = time.monotonic()
    try:
        s.bind((iface, ETH_P_IP))
        s.send(frame)
        time.sleep(1.0)
        s.send(frame)  # one "retransmission", as a real client would
    finally:
        s.close()
    deadline = t0 + timeout
    while time.monotonic() < deadline:
        cls, detail = classify_frames(list(cap.frames), t0, 4, p["src"], p["dst"], 6, sport, p["port"])
        if cls:
            if p["proto"] == "ack" and detail == "rst":
                return {"class": "ACCEPT", "detail": "rst (reached the TCP stack)", "sport": sport, "t0": t0}
            return {"class": cls, "detail": detail, "sport": sport, "t0": t0}
        time.sleep(0.1)
    return {"class": "DROP", "detail": "timeout", "sport": sport, "t0": t0}


def run_probe(p, args, cap, out):
    results = []
    for i in range(p["count"]):
        if i:
            time.sleep(0.05)
        try:
            if p["proto"] in ("tcp", "udp"):
                r = probe_l4(p, args.timeout)
            elif p["proto"] == "icmp":
                r = probe_icmp(p, args.timeout)
            elif p["proto"] == "nd":
                r = probe_nd(p, args.timeout, args.iface)
            else:
                r = probe_raw_tcp(p, args.timeout, args.iface, args.dmac, cap)
        except Exception as e:  # noqa: BLE001 - a probe error is a result
            r = {"class": "ERROR", "detail": "%s: %s" % (type(e).__name__, e)}
        results.append(r)
    out.extend(results)


def refine(p, r, cap):
    """Use captured frames to say why a TCP/UDP probe was not accepted."""
    if cap is None or p["proto"] not in ("tcp", "udp") or r["class"] not in ("REJECT", "DROP"):
        return
    num = 6 if p["proto"] == "tcp" else 17
    cls, detail = classify_frames(list(cap.frames), r.get("t0", 0), p["fam"], p["src"], p["dst"],
                                  num, r.get("sport"), p["port"])
    if cls == "REJECT":
        r["class"], r["detail"] = "REJECT", detail
    elif cls is None and r["class"] == "REJECT":
        r["detail"] += " (no frame captured)"


def cmd_batch(args):
    probes = []
    with open(args.lines, encoding="utf-8") as f:
        for raw in f:
            if raw.strip():
                try:
                    probes.append(parse_line(raw))
                except ValueError as e:
                    probes.append({"line": raw.strip(), "error": str(e)})
    cap = None if args.no_capture else Capture(args.iface)
    outs = [[] for _ in probes]
    threads = []
    for p, out in zip(probes, outs):
        if "error" in p:
            out.append({"class": "ERROR", "detail": p["error"]})
            continue
        t = threading.Thread(target=run_probe, args=(p, args, cap, out), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(args.timeout * 60 + 30)
    if cap is not None:
        cap.close()
    for p, out in zip(probes, outs):
        for r in out:
            if "error" not in p:
                refine(p, r, cap)
            r.pop("t0", None)
    doc = {"probes": [dict({k: v for k, v in p.items() if k != "fam"}, results=out)
                      for p, out in zip(probes, outs)]}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
    return 0


def cmd_hold(args):
    fam = family_of(args.dst)
    result = {"class": "ERROR", "detail": "not started"}
    try:
        s, _sport = bound_socket(fam, socket.SOCK_STREAM, args.src, None)
        s.settimeout(args.timeout)
        s.connect(sockaddr(args.dst, args.port, fam))
        if not s.recv(64).startswith(b"ok"):
            raise OSError(errno.EPROTO, "no ok on connect")
        with open(os.path.join(args.ctl, "ready"), "w", encoding="ascii") as f:
            f.write("ok\n")
        go = os.path.join(args.ctl, "go")
        deadline = time.monotonic() + 120
        while not os.path.exists(go):
            if time.monotonic() > deadline:
                raise OSError(errno.ETIMEDOUT, "no go")
            time.sleep(0.05)
        s.send(b"again\n")
        reply = s.recv(64)
        result = ({"class": "ACCEPT", "detail": "ok on the held flow"} if reply.startswith(b"ok")
                  else {"class": "ERROR", "detail": "reply %r" % reply[:16]})
        s.close()
    except OSError as e:
        cls, detail = errno_class(e)
        result = {"class": cls, "detail": detail}
    with open(os.path.join(args.ctl, "result"), "w", encoding="utf-8") as f:
        json.dump(result, f)
    return 0


def main(argv):
    ap = argparse.ArgumentParser(prog="probe.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("batch")
    b.add_argument("--lines", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--iface", default="vp")
    b.add_argument("--dmac")
    b.add_argument("--timeout", type=float, default=3.0)
    b.add_argument("--no-capture", action="store_true")
    h = sub.add_parser("hold")
    h.add_argument("--src", required=True)
    h.add_argument("--dst", required=True)
    h.add_argument("--port", type=int, required=True)
    h.add_argument("--ctl", required=True)
    h.add_argument("--timeout", type=float, default=3.0)
    args = ap.parse_args(argv[1:])
    return cmd_batch(args) if args.cmd == "batch" else cmd_hold(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
