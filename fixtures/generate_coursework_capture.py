#!/usr/bin/env python3
"""Generate a deterministic synthetic Ethernet/IPv4 coursework capture."""
import hashlib
import json
import socket
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "coursework_attribution.pcapng"


def block(kind, body):
    body += bytes((-len(body)) % 4)
    size = 12 + len(body)
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + bytes((-len(value)) % 4)


def packet_block(frame, timestamp_us, process_index=None):
    body = struct.pack("<IIIII", 0, timestamp_us >> 32, timestamp_us & 0xFFFFFFFF,
                       len(frame), len(frame))
    body += frame + bytes((-len(frame)) % 4)
    if process_index is not None:
        body += option(0x8001, struct.pack("<I", process_index))
    body += b"\0\0\0\0"
    return block(6, body)


def process_block(pid, name):
    body = struct.pack("<I", pid) + option(2, name.encode("ascii")) + b"\0\0\0\0"
    return block(0x80000001, body)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src, dst, protocol, payload, ident):
    src_bytes = socket.inet_aton(src)
    dst_bytes = socket.inet_aton(dst)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                         0x4000, 64, protocol, 0, src_bytes, dst_bytes)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ethernet(src, dst, ethertype, payload):
    return bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", "")) \
        + struct.pack("!H", ethertype) + payload


def udp(src_port, dst_port, payload=b""):
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def icmp(kind, code, payload=b"", identifier=0, sequence=0):
    header = struct.pack("!BBHHH", kind, code, 0, identifier, sequence)
    message = bytearray(header + payload)
    struct.pack_into("!H", message, 2, checksum(bytes(message)))
    return bytes(message)


def arp_request():
    host = bytes.fromhex("020000000011")
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, host,
                       socket.inet_aton("192.0.2.10"), b"\0" * 6,
                       socket.inet_aton("198.51.100.20"))


def make_capture():
    # Every address and identity is reserved/documentation-only or synthetic.
    host_mac = "02:00:00:00:00:11"
    server_mac = "02:00:00:00:00:24"
    router_mac = "02:00:00:00:00:01"
    frames = [
        (100_000, ethernet(host_mac, server_mac, 0x0800,
                           ipv4("192.0.2.10", "203.0.113.24", 6,
                                struct.pack("!HHIIHHHH", 51514, 443, 1, 0,
                                            (5 << 12) | 2, 4096, 0, 0), 1)), 0),
        (250_000, ethernet(host_mac, server_mac, 0x0800,
                           ipv4("192.0.2.10", "203.0.113.24", 17,
                                udp(53000, 53, b"demo-query"), 2)), 0),
        (500_000, ethernet(host_mac, router_mac, 0x0800,
                           ipv4("192.0.2.10", "198.51.100.20", 1,
                                icmp(8, 0, identifier=0x2202, sequence=1), 3)), 1),
        (700_000, ethernet(router_mac, host_mac, 0x0800,
                           ipv4("198.51.100.20", "192.0.2.10", 1,
                                icmp(0, 0, identifier=0x2202, sequence=1), 4)), 1),
    ]
    quote = ipv4("192.0.2.10", "203.0.113.53", 17, udp(44000, 33434), 5)
    frames.extend([
        (900_000, ethernet(router_mac, host_mac, 0x0800,
                           ipv4("198.51.100.1", "192.0.2.10", 1,
                                icmp(11, 0, quote), 6)), 1),
        (1_100_000, ethernet(router_mac, host_mac, 0x0800,
                             ipv4("198.51.100.1", "192.0.2.10", 1,
                                  icmp(3, 3, quote), 7)), 1),
        (1_300_000, ethernet("02:00:00:00:00:11", "ff:ff:ff:ff:ff:ff",
                             0x0806, arp_request()), None),
    ])

    shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb = struct.pack("<HHI", 1, 0, 65535) + b"\0\0\0\0"
    output = bytearray(block(0x0A0D0D0A, shb))
    output.extend(block(1, idb))
    output.extend(process_block(41001, "demo-curl"))
    output.extend(process_block(42002, "demo-ping"))
    for timestamp, frame, process_index in frames:
        output.extend(packet_block(frame, timestamp, process_index))
    return bytes(output), frames


if __name__ == "__main__":
    data, packets = make_capture()
    OUT.write_bytes(data)
    manifest = {
        "synthetic_only": True,
        "generator": "generate_coursework_capture.py",
        "file": OUT.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "packet_count": len(packets),
        "processes": [
            {"pid": 41001, "name": "demo-curl"},
            {"pid": 42002, "name": "demo-ping"},
        ],
    }
    (HERE / "coursework_attribution.manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(manifest, indent=2))
