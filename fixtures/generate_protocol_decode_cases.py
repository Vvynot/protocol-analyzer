#!/usr/bin/env python3
"""Generate fixed synthetic frames for protocol-layer and offset regression checks."""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "protocol_decode_cases.pcapng"


def block(kind, body):
    body += bytes((-len(body)) % 4)
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def interface(linktype):
    return block(1, struct.pack("<HHI", linktype, 0, 65535) + b"\0\0\0\0")


def packet(interface_id, timestamp, frame, original_len=None):
    original_len = len(frame) if original_len is None else original_len
    body = struct.pack("<IIIII", interface_id, 0, timestamp, len(frame), original_len)
    body += frame + bytes((-len(frame)) % 4) + b"\0\0\0\0"
    return block(6, body)


def ipv4(protocol, payload, src=(192, 0, 2, 10), dst=(198, 51, 100, 20), ident=1):
    length = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4B4B", 0x45, 0, length, ident, 0x4000, 64,
                         protocol, 0, *src, *dst)
    return header + payload


def ethernet(payload, ethertype=0x0800):
    return bytes.fromhex("020000000024020000000011") + struct.pack("!H", ethertype) + payload


def icmp(kind, code=0, payload=b"", ident=0x1234, seq=1):
    return struct.pack("!BBHHH", kind, code, 0, ident, seq) + payload


def udp(source, destination):
    return struct.pack("!HHHH", source, destination, 8, 0)


quote = ipv4(17, udp(44000, 33434), src=(192, 0, 2, 10), dst=(203, 0, 113, 53))[:28]
frames = [
    (0, ethernet(ipv4(1, icmp(8))), None),
    (0, ethernet(ipv4(1, icmp(0))), None),
    (0, ethernet(ipv4(1, icmp(11, payload=quote, ident=2))), None),
    (0, ethernet(ipv4(1, icmp(3, code=3, payload=quote, ident=3))), None),
    (0, bytes.fromhex("0200000000240200000000118100002a0800")
        + ipv4(17, udp(53000, 53)), None),
    (0, bytes.fromhex("02000000002402000000"), 60),
    (0, ethernet(ipv4(6, bytes.fromhex("1234005000000001"))[:14]), 14 + len(ipv4(6, bytes.fromhex("1234005000000001")))),
    (1, ipv4(1, icmp(8, ident=0x5678)), None),
]

shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
output = bytearray(shb)
output.extend(interface(1))
output.extend(interface(101))
for timestamp, (iface, frame, orig) in enumerate(frames, start=1):
    output.extend(packet(iface, timestamp * 1000, frame, orig))

OUT.write_bytes(output)
manifest = {
    "synthetic_only": True,
    "generator": "generate_protocol_decode_cases.py",
    "file": OUT.name,
    "sha256": hashlib.sha256(output).hexdigest(),
    "packet_count": len(frames),
    "linktypes_by_packet": [1, 1, 1, 1, 1, 1, 1, 101],
    "cases": [
        "Ethernet / IPv4 / ICMPv4 echo request",
        "Ethernet / IPv4 / ICMPv4 echo reply",
        "Ethernet / IPv4 / ICMPv4 time exceeded with quoted IPv4/UDP",
        "Ethernet / IPv4 / ICMPv4 destination unreachable with quoted IPv4/UDP",
        "single 802.1Q VLAN / IPv4 / UDP",
        "truncated Ethernet header with larger original length",
        "truncated IPv4 header with larger original length",
        "raw IPv4 / ICMPv4 echo request",
    ],
}
(HERE / "protocol_decode_cases.manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(json.dumps(manifest, indent=2))
