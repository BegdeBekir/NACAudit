"""NACAudit — does the switch port make a device authenticate before it reaches the network?

Plugged into a wired port (Linux, root), NACAudit finds out how network access control is enforced:

1. it listens: EAP requests from the switch (802.1X is on), and traffic of other hosts reaching the port before any
   authentication (a port that forwards before 802.1X, multi-host mode, or no NAC at all);
2. it sends an EAPOL-Start and answers the identity request with an anonymous identity: the switch / RADIUS reveals
   whether 802.1X is enforced and which EAP method it proposes; with --probe-methods each method is requested in turn
   (EAP-NAK) to list the ones the server accepts — MD5, LEAP and GTC are the weak ones. No credential is ever sent:
   every exchange ends with EAPOL-Logoff before a password would be needed;
3. it asks for a DHCP lease (DISCOVER only, never REQUEST): an offer means the unauthenticated device is already on a
   network — no NAC, a guest / auth-fail VLAN, MAC authentication bypass (MAB) accepting this MAC, or fail-open.

With --pcap it judges a capture taken on the port instead."""
from __future__ import annotations

import asyncio
import os
import random
import select
import socket
import struct
import time

from . import __version__
from . import _core as core
from . import _pcap as pcap

PAE_GROUP = bytes.fromhex("0180c2000003")
ETH_EAPOL = 0x888E
EAP_TYPES = {1: "Identity", 3: "NAK", 4: "EAP-MD5", 6: "EAP-GTC", 13: "EAP-TLS", 17: "LEAP", 21: "EAP-TTLS", 25: "PEAP",
             43: "EAP-FAST", 52: "EAP-PWD", 55: "TEAP"}
WEAK = {4: "EAP-MD5", 17: "LEAP", 6: "EAP-GTC"}
PROBE_TYPES = [25, 21, 13, 43, 55, 4, 17, 6, 52]
COLUMNS = [("item", "CHECK"), ("value", "RESULT"), ("detail", "DETAIL")]


def mac_s(b: bytes) -> str:
    return ":".join("%02x" % x for x in b)


def own_mac(iface: str) -> bytes:
    try:
        with open("/sys/class/net/%s/address" % iface) as f:
            return bytes.fromhex(f.read().strip().replace(":", ""))
    except (OSError, ValueError):
        return bytes([0x02]) + os.urandom(5)


# --------------------------------------------------------------------------- frames

def eapol(src: bytes, ptype: int, body: bytes = b"", dst: bytes = PAE_GROUP, version: int = 2) -> bytes:
    return dst + src + struct.pack(">HBBH", ETH_EAPOL, version, ptype, len(body)) + body


def eap_response(ident: int, typ: int, data: bytes) -> bytes:
    return struct.pack(">BBHB", 2, ident, 5 + len(data), typ) + data


def parse_eapol(fr: bytes):
    """Ethernet frame -> {'src', 'dst', 'version', 'ptype', 'code', 'id', 'type', 'data'} or None."""
    if len(fr) < 18:
        return None
    off = 12
    et = struct.unpack_from(">H", fr, off)[0]
    if et == 0x8100:
        off += 4
        et = struct.unpack_from(">H", fr, off)[0]
    if et != ETH_EAPOL:
        return None
    ver, ptype, ln = fr[off + 2], fr[off + 3], struct.unpack_from(">H", fr, off + 4)[0]
    out = {"dst": mac_s(fr[:6]), "src": mac_s(fr[6:12]), "version": ver, "ptype": ptype, "code": None, "id": None, "type": None, "data": b""}
    body = fr[off + 6:off + 6 + ln]
    if ptype == 0 and len(body) >= 4:
        out["code"], out["id"] = body[0], body[1]
        plen = struct.unpack_from(">H", body, 2)[0]
        if out["code"] in (1, 2) and len(body) >= 5:
            out["type"], out["data"] = body[4], body[5:plen]
    return out


def dhcp_discover(src: bytes, xid: int) -> bytes:
    bootp = struct.pack(">BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                        src + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    opts = b"\x63\x82\x53\x63" + b"\x35\x01\x01" + b"\x37\x06\x01\x03\x06\x0f\x2a\x77" + b"\x0c\x07nacprob" + b"\xff"
    udp_payload = bootp + opts
    udp = struct.pack(">HHHH", 68, 67, 8 + len(udp_payload), 0) + udp_payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), random.randint(0, 0xFFFF), 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
    s = sum(struct.unpack(">10H", ip))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    ip = ip[:10] + struct.pack(">H", ~s & 0xFFFF) + ip[12:]
    return b"\xff" * 6 + src + b"\x08\x00" + ip + udp


def parse_offer(fr: bytes, xid: int):
    if len(fr) < 14 + 20 + 8 + 240 or fr[12:14] != b"\x08\x00":
        return None
    ihl = (fr[14] & 0x0F) * 4
    if fr[14 + 9] != 17:
        return None
    u = 14 + ihl
    sport, dport = struct.unpack_from(">HH", fr, u)
    if sport != 67 or dport != 68:
        return None
    b = fr[u + 8:]
    if b[0] != 2 or struct.unpack_from(">I", b, 4)[0] != xid:
        return None
    out = {"address": socket.inet_ntoa(b[16:20]), "server": socket.inet_ntoa(fr[14 + 12:14 + 16]), "router": "", "dns": [],
           "domain": "", "mask": ""}
    p = 240
    while p + 2 <= len(b) and b[p] != 255:
        if b[p] == 0:
            p += 1
            continue
        t, ln = b[p], b[p + 1]
        v = b[p + 2:p + 2 + ln]
        if t == 1 and ln == 4:
            out["mask"] = socket.inet_ntoa(v)
        elif t == 3 and ln >= 4:
            out["router"] = socket.inet_ntoa(v[:4])
        elif t == 6:
            out["dns"] = [socket.inet_ntoa(v[i:i + 4]) for i in range(0, ln - ln % 4, 4)]
        elif t == 15:
            out["domain"] = v.decode("ascii", "replace").strip("\0")
        elif t == 54 and ln == 4:
            out["server"] = socket.inet_ntoa(v)
        p += 2 + ln
    return out


# --------------------------------------------------------------------------- observation

class Port:
    """What was learnt about the port."""

    def __init__(self) -> None:
        self.authenticator = ""                                   # MAC of the switch sending EAP
        self.eap_requests = 0
        self.identity_requests = 0
        self.eapol_version = 0
        self.first_method = None
        self.methods: dict = {}                                   # EAP type -> 'accepted' / 'refused' / 'no answer'
        self.other_hosts: set = set()
        self.other_frames = 0
        self.protocols: dict = {}
        self.dhcp = None
        self.sent = False

    def see(self, fr: bytes, me: bytes) -> None:
        e = parse_eapol(fr)
        if e:
            if fr[6:12] != me and e["code"] == 1:
                self.authenticator = e["src"]
                self.eap_requests += 1
                self.eapol_version = max(self.eapol_version, e["version"])
                if e["type"] == 1:
                    self.identity_requests += 1
            return
        src = fr[6:12]
        if src == me or len(fr) < 14:
            return
        et = struct.unpack_from(">H", fr, 12)[0]
        if et <= 1500:                                            # 802.3 / LLC: switch protocols (CDP, STP, ...)
            return
        self.other_frames += 1
        self.other_hosts.add(mac_s(src))
        name = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x88CC: "LLDP", 0x8100: "802.1Q"}.get(et, "0x%04x" % et)
        if name != "LLDP":
            self.protocols[name] = self.protocols.get(name, 0) + 1
        else:
            self.other_frames -= 1
            self.other_hosts.discard(mac_s(src))


class Wire:
    def __init__(self, iface: str) -> None:
        if not hasattr(socket, "AF_PACKET"):
            raise core.TargetError("live mode needs Linux (AF_PACKET); capture on the port with tcpdump and use --pcap")
        try:
            self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        except PermissionError as e:
            raise core.TargetError("raw sockets need root or CAP_NET_RAW (%s)" % e)
        self.s.bind((iface, 0))
        try:                                                      # receive the PAE group address
            idx = socket.if_nametoindex(iface)
            mreq = struct.pack("iHH8s", idx, 1, 6, PAE_GROUP + b"\0\0")
            self.s.setsockopt(263, 1, mreq)                       # SOL_PACKET, PACKET_ADD_MEMBERSHIP (multicast)
            self.s.setsockopt(263, 1, struct.pack("iHH8s", idx, 2, 0, b""))   # all multicast
        except OSError:
            pass
        self.iface = iface

    def send(self, fr: bytes) -> None:
        self.s.send(fr)

    def recv(self, timeout: float):
        r, _, _ = select.select([self.s], [], [], max(0.0, timeout))
        if not r:
            return None
        fr, addr = self.s.recvfrom(65535)
        if addr[2] == socket.PACKET_OUTGOING:
            return b""
        return fr

    def close(self) -> None:
        self.s.close()


def listen(w: Wire, port: Port, me: bytes, seconds: float, until=None):
    end = time.time() + seconds
    while time.time() < end:
        fr = w.recv(end - time.time())
        if fr is None:
            break
        if not fr:
            continue
        port.see(fr, me)
        if until:
            r = until(fr)
            if r is not None:
                return r
    return None


def eap_exchange(w: Wire, port: Port, me: bytes, identity: str, want: int = 0, timeout: float = 5.0):
    """EAPOL-Start -> identity -> (NAK for ``want``) -> the server's next request type, or 'failure' / None; then Logoff."""
    def eap_req(fr):
        e = parse_eapol(fr)
        if e and fr[6:12] != me and e["code"] in (1, 3, 4):
            return e
        return None
    try:
        w.send(eapol(me, 1))
        port.sent = True
        e = listen(w, port, me, timeout, eap_req)
        if e is None:
            return None
        dst = bytes.fromhex(e["src"].replace(":", ""))
        if e["type"] != 1:
            return e["type"]
        w.send(eapol(me, 0, eap_response(e["id"], 1, identity.encode()), dst=dst))
        e = listen(w, port, me, timeout, eap_req)
        if e is None:
            return None
        if e["code"] == 4:
            return "failure"
        if e["code"] == 3:
            return "success"
        proposed = e["type"]
        if port.first_method is None:
            port.first_method = proposed
        if not want or want == proposed:
            return proposed
        w.send(eapol(me, 0, eap_response(e["id"], 3, bytes([want])), dst=dst))
        e = listen(w, port, me, timeout, eap_req)
        if e is None:
            return None
        if e["code"] == 4:
            return "failure"
        return e["type"]
    finally:
        try:
            w.send(eapol(me, 2))                                  # EAPOL-Logoff: leave no half-open session
        except OSError:
            pass


def dhcp_probe(w: Wire, port: Port, me: bytes, timeout: float):
    xid = random.randint(1, 0xFFFFFFFF)
    w.send(dhcp_discover(me, xid))
    port.dhcp = listen(w, port, me, timeout, lambda fr: parse_offer(fr, xid))
    if port.dhcp is None:                                         # one retry
        w.send(dhcp_discover(me, xid))
        port.dhcp = listen(w, port, me, timeout, lambda fr: parse_offer(fr, xid))
    return port.dhcp


def live(args) -> tuple[Port, str]:
    iface = args.interface or pcap.default_interface()
    if not iface:
        raise core.TargetError("no network interface found; give one with -i")
    me = own_mac(iface)
    port = Port()
    w = Wire(iface)
    try:
        core.info("nacaudit: listening on %s for %ds" % (iface, args.duration), args.quiet)
        listen(w, port, me, args.duration)
        if not args.passive:
            core.info("nacaudit: EAPOL-Start with identity '%s'" % args.identity, args.quiet)
            r = eap_exchange(w, port, me, args.identity, timeout=args.timeout * 2)
            if isinstance(r, int):
                port.methods[r] = "accepted"
            if args.probe_methods and port.authenticator:
                for t in PROBE_TYPES:
                    if t in port.methods:
                        continue
                    time.sleep(args.delay)
                    r = eap_exchange(w, port, me, args.identity, want=t, timeout=args.timeout * 2)
                    port.methods[t] = "accepted" if r == t else "refused" if r is not None else "no answer"
            if not args.no_dhcp:
                core.info("nacaudit: DHCP DISCOVER (no lease is taken)", args.quiet)
                dhcp_probe(w, port, me, args.timeout * 2)
    finally:
        w.close()
    return port, iface


def offline(args) -> tuple[Port, str]:
    port = Port()
    frames = list(pcap.read_file(args.pcap))
    me = b""
    # the port's own host: the station that sends EAPOL-Start / responses, else the most frequent source
    for _, fr in frames:
        e = parse_eapol(fr)
        if e and (e["ptype"] in (1, 2) or e["code"] == 2):
            me = fr[6:12]
            break
    for _, fr in frames:
        port.see(fr, me)
        e = parse_eapol(fr)
        if e and e["code"] == 1 and e["type"] not in (None, 1) and port.first_method is None:
            port.first_method = e["type"]
        off = parse_offer(fr, struct.unpack_from(">I", fr, 46)[0]) if len(fr) > 300 else None
        if off:
            port.dhcp = off
    return port, args.pcap


# --------------------------------------------------------------------------- findings

def judge(port: Port, where: str, args) -> tuple[list, list]:
    rows, out = [], []

    def row(item, value, detail=""):
        rows.append({"item": item, "value": value, "detail": detail})

    def add(check, title, sev, detail, ev, fix):
        out.append(core.Finding(where, None, check, title, sev, detail, ev, fix))

    dot1x = bool(port.authenticator)
    row("802.1X", "enforced by %s" % port.authenticator if dot1x else "no EAP from the switch",
        "%d EAP request(s), EAPOL v%d" % (port.eap_requests, port.eapol_version) if dot1x else "")
    if port.first_method is not None:
        row("first EAP method", EAP_TYPES.get(port.first_method, port.first_method))
    for t, st in sorted(port.methods.items()):
        row("EAP method", "%s %s" % (EAP_TYPES.get(t, t), st))
    pre = sorted(port.other_hosts)
    row("traffic before authentication", "%d frame(s) from %d host(s)" % (port.other_frames, len(pre)),
        ", ".join("%s x%d" % kv for kv in sorted(port.protocols.items())))
    if port.dhcp:
        d = port.dhcp
        row("DHCP without authentication", "offer %s from %s" % (d["address"], d["server"]),
            "router %s, DNS %s, domain %s" % (d["router"], ",".join(d["dns"]), d["domain"]))
    elif not args.no_dhcp and not args.pcap and not args.passive:
        row("DHCP without authentication", "no offer")
    ev = {"authenticator": port.authenticator, "dhcp": port.dhcp, "hosts_before_auth": pre[:20], "protocols": port.protocols}
    access = bool(port.dhcp) or len(pre) >= 2
    if not dot1x and access:
        add("nac-none", "No network access control on the port", "high",
            "The switch never asked for 802.1X%s, yet the port %s. Any device plugged into a wall socket — an attacker's "
            "laptop or a drop box — is on the internal network." % (
                "" if args.passive else " (not even after an EAPOL-Start)",
                "handed out a DHCP lease (%s, router %s)" % (port.dhcp["address"], port.dhcp["router"]) if port.dhcp else
                "carries traffic of %d other hosts" % len(pre)), ev,
            "Enable 802.1X (with MAB only for devices that cannot do 802.1X, profiled and restricted) on every access port; "
            "shut unused ports.")
    elif dot1x and port.dhcp:
        add("nac-preauth-access", "Network access before 802.1X authentication (DHCP lease offered)", "high",
            "802.1X is running, but the unauthenticated port still got a DHCP offer for %s (router %s, DNS %s, domain %s). "
            "Either the port forwards before authentication (open / low-impact mode, multi-host), an unauthenticated "
            "device lands in a guest / auth-fail VLAN, or MAB accepted this MAC address. Check what that network reaches "
            "(SegmentCheck, GuestNetAudit)." % (port.dhcp["address"], port.dhcp["router"], ",".join(port.dhcp["dns"]), port.dhcp["domain"]),
            ev, "Use closed mode (no traffic before authentication) or restrict the pre-auth ACL / guest VLAN to DHCP, DNS and "
            "the NAC portal; profile MAB devices.")
    elif dot1x and len(pre) >= 2:
        add("nac-preauth-traffic", "Traffic of other hosts reaches the port before authentication", "medium",
            "While unauthenticated the port received %d frames from %d hosts (%s): the port is not in closed mode, or runs "
            "multi-host / multi-domain authentication that lets an attacker ride an authenticated device's session." % (
                port.other_frames, len(pre), ", ".join(port.protocols)), ev,
            "Closed mode on access ports; multi-auth instead of multi-host where several devices share a port.")
    weak = [WEAK[t] for t, st in port.methods.items() if t in WEAK and st == "accepted"]
    if port.first_method in WEAK:
        weak.insert(0, WEAK[port.first_method])
    weak = list(dict.fromkeys(weak))
    if weak:
        add("nac-weak-eap", "The RADIUS server accepts %s on the wired port" % ", ".join(weak), "high",
            "%s runs without a TLS tunnel: the challenge / response is crackable offline and the switch-side identity can be "
            "replayed by a device that sniffs a legitimate login (e.g. a phone's)." % ", ".join(weak),
            dict(ev, methods={EAP_TYPES.get(t, t): s for t, s in port.methods.items()}),
            "Allow EAP-TLS (or PEAP / TTLS with server validation) only on the wired policy.")
    if dot1x and port.eapol_version and port.eapol_version < 3 and not port.dhcp and not pre:
        add("nac-no-macsec", "802.1X without MACsec (EAPOL v%d)" % port.eapol_version, "low",
            "The port authenticates the device once and then trusts its MAC address: an attacker with a hub or a bridge "
            "between a legitimate device and the wall socket rides the authenticated session (802.1X shadowing).", ev,
            "Where the hardware allows, enable MACsec (802.1AE / EAPOL v3) for sensitive ports.")
    if dot1x:
        add("nac-8021x-enabled", "802.1X enforced by %s" % port.authenticator, "info",
            "First EAP method proposed: %s." % EAP_TYPES.get(port.first_method, port.first_method or "none (no identity answered)"),
            ev, "")
    return out, rows


async def run(args) -> int:
    report = core.Report("nacaudit", __version__, targets=1)
    try:
        port, where = await asyncio.to_thread(offline if args.pcap else live, args)
    except (OSError, ValueError) as e:
        raise core.TargetError(str(e))
    report.findings, report.results = judge(port, where, args)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("nacaudit", "Check a wired port's network access control: is 802.1X enforced, which EAP methods the "
                         "RADIUS server accepts, does traffic or a DHCP lease reach an unauthenticated device. No credential "
                         "is ever sent.", __version__,
                         epilog="examples:\n  sudo nacaudit -i eth0\n  sudo nacaudit -i eth0 --probe-methods -o nac.json\n"
                                "  nacaudit --pcap port.pcap")
    g = p.add_argument_group("port")
    g.add_argument("-i", "--interface", default="", help="wired interface plugged into the port (Linux; default: first up)")
    g.add_argument("--duration", type=int, default=30, metavar="SECONDS", help="listen this long first (default %(default)s; "
                   "switches repeat EAP requests every 30 s)")
    g.add_argument("--identity", default="anonymous", help="outer identity for the EAP start (default %(default)s)")
    g.add_argument("--probe-methods", action="store_true", help="request every EAP method in turn (NAK) to list the accepted ones")
    g.add_argument("--delay", type=float, default=2.0, metavar="S", help="pause between method probes (default %(default)s)")
    g.add_argument("--passive", action="store_true", help="only listen: no EAPOL-Start, no DHCP")
    g.add_argument("--no-dhcp", action="store_true", help="do not send a DHCP DISCOVER")
    g.add_argument("--pcap", help="judge a capture taken on the port instead")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
