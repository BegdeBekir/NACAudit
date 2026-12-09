import json
import socket
import struct

import pytest

from nacaudit import cli
from nacaudit import _pcap as pcap

SW = bytes.fromhex("020000aa0001")       # switch / authenticator
ME = bytes.fromhex("020000bb0002")       # the auditing laptop
OTHER = bytes.fromhex("020000cc0003")


def eap_request(ident, typ, data=b"", src=SW, version=2):
    return cli.eapol(src, 0, struct.pack(">BBHB", 1, ident, 5 + len(data), typ) + data, dst=ME, version=version)


def dhcp_offer(xid, yiaddr="10.9.9.80", server="10.9.9.1", domain=b"guest.lab"):
    bootp = struct.pack(">BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, 0, b"\0" * 4, socket.inet_aton(yiaddr),
                        socket.inet_aton(server), b"\0" * 4, ME + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    opts = (b"\x63\x82\x53\x63" + b"\x35\x01\x02" + b"\x36\x04" + socket.inet_aton(server) + b"\x01\x04" + socket.inet_aton("255.255.255.0")
            + b"\x03\x04" + socket.inet_aton(server) + b"\x06\x04" + socket.inet_aton(server)
            + bytes([15, len(domain)]) + domain + b"\xff")
    payload = bootp + opts
    udp = struct.pack(">HHHH", 67, 68, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(server), b"\xff" * 4)
    return b"\xff" * 6 + SW + b"\x08\x00" + ip + udp


def arp_from(mac):
    return b"\xff" * 6 + mac + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) + mac + b"\x0a\x09\x09\x05" + b"\0" * 6 + b"\x0a\x09\x09\x01"


def write(tmp_path, frames, name="port.pcap"):
    p = tmp_path / name
    pcap.write_file(str(p), [(1700000000 + i, f) for i, f in enumerate(frames)])
    return str(p)


def run(tmp_path, frames, *extra):
    p = write(tmp_path, frames)
    out = tmp_path / "nac.json"
    assert cli.main(["--pcap", p, "-o", str(out), "-q", "--no-color", *extra]) == 0
    return json.loads(out.read_text())


def checks(report):
    return {f["check"]: f["severity"] for f in report["findings"]}


# --------------------------------------------------------------------------- frames

def test_eapol_start_roundtrip():
    fr = cli.eapol(ME, 1)
    e = cli.parse_eapol(fr)
    assert e["ptype"] == 1 and e["src"] == "02:00:00:bb:00:02" and e["dst"] == "01:80:c2:00:00:03"
    assert e["version"] == 2


def test_eap_response_identity():
    body = cli.eap_response(7, 1, b"anonymous")
    e = cli.parse_eapol(cli.eapol(ME, 0, body))
    assert e["code"] == 2 and e["id"] == 7 and e["type"] == 1 and e["data"] == b"anonymous"


def test_eap_request_and_vlan_tag():
    fr = eap_request(3, 25, b"\x20")
    e = cli.parse_eapol(fr)
    assert e["code"] == 1 and e["type"] == 25
    tagged = fr[:12] + b"\x81\x00\x00\x0a" + fr[12:]
    assert cli.parse_eapol(tagged)["type"] == 25


def test_parse_eapol_rejects_other_frames():
    assert cli.parse_eapol(arp_from(OTHER)) is None
    assert cli.parse_eapol(b"\x00" * 10) is None


def test_dhcp_discover_is_a_discover():
    fr = cli.dhcp_discover(ME, 0x1234)
    assert fr[:6] == b"\xff" * 6 and fr[12:14] == b"\x08\x00"
    bootp = fr[14 + 20 + 8:]
    assert bootp[0] == 1 and struct.unpack_from(">I", bootp, 4)[0] == 0x1234
    assert b"\x35\x01\x01" in bootp[236:]            # message type DISCOVER, never REQUEST
    assert b"\x35\x01\x03" not in bootp[236:]


def test_parse_offer():
    off = cli.parse_offer(dhcp_offer(0xABCD), 0xABCD)
    assert off["address"] == "10.9.9.80" and off["router"] == "10.9.9.1" and off["dns"] == ["10.9.9.1"]
    assert off["domain"] == "guest.lab" and off["mask"] == "255.255.255.0"
    assert cli.parse_offer(dhcp_offer(0xABCD), 0x1111) is None


def test_port_ignores_own_and_lldp_frames():
    port = cli.Port()
    port.see(arp_from(ME), ME)
    lldp = b"\x01\x80\xc2\x00\x00\x0e" + SW + b"\x88\xcc" + b"\x00" * 40
    port.see(lldp, ME)
    assert port.other_frames == 0 and not port.other_hosts
    port.see(arp_from(OTHER), ME)
    assert port.other_frames == 1 and port.protocols == {"ARP": 1}


# --------------------------------------------------------------------------- judging captures

def test_closed_port_8021x_only(tmp_path):
    r = run(tmp_path, [cli.eapol(ME, 1), eap_request(1, 1), cli.eapol(ME, 0, cli.eap_response(1, 1, b"anonymous")),
                       eap_request(2, 25, b"\x20"), cli.eapol(ME, 2)])
    c = checks(r)
    assert c.get("nac-8021x-enabled") == "info"
    assert "nac-none" not in c and "nac-preauth-access" not in c
    assert c.get("nac-no-macsec") == "low"


def test_fail_open_dhcp_before_auth(tmp_path):
    frames = [cli.eapol(ME, 1), eap_request(1, 1), eap_request(2, 25, b"\x20"), dhcp_offer(0x5555)]
    r = run(tmp_path, frames)
    c = checks(r)
    assert c["nac-preauth-access"] == "high"
    f = [f for f in r["findings"] if f["check"] == "nac-preauth-access"][0]
    assert "10.9.9.80" in f["detail"]


def test_no_nac_at_all(tmp_path):
    r = run(tmp_path, [arp_from(OTHER), arp_from(bytes.fromhex("020000dd0004")), dhcp_offer(0x7777)])
    assert checks(r)["nac-none"] == "high"


def test_weak_first_method(tmp_path):
    r = run(tmp_path, [cli.eapol(ME, 1), eap_request(1, 1), cli.eapol(ME, 0, cli.eap_response(1, 1, b"anonymous")),
                       eap_request(2, 4, b"\x10" + b"\x00" * 16)])
    c = checks(r)
    assert c["nac-weak-eap"] == "high"
    assert "EAP-MD5" in [f for f in r["findings"] if f["check"] == "nac-weak-eap"][0]["title"]


def test_macsec_capable_port_not_flagged(tmp_path):
    r = run(tmp_path, [cli.eapol(ME, 1), eap_request(1, 1, version=3), eap_request(2, 25, b"\x20", version=3)])
    assert "nac-no-macsec" not in checks(r)


def test_results_table_rows(tmp_path):
    r = run(tmp_path, [cli.eapol(ME, 1), eap_request(1, 1), eap_request(2, 25, b"\x20")])
    items = {row["item"] for row in r["results"]}
    assert "802.1X" in items


def test_missing_pcap_is_an_error(tmp_path):
    with pytest.raises(SystemExit) as e:
        cli.main(["--pcap", str(tmp_path / "nope.pcap"), "-q"])
    assert e.value.code == 2


def test_parser_defaults():
    a = cli.parser().parse_args([])
    assert a.duration == 30 and a.identity == "anonymous" and not a.probe_methods and not a.passive
