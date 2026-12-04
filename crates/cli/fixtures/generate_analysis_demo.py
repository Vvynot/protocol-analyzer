#!/usr/bin/env python3
"""Create the small, synthetic offline analysis-demo.pcap; never overwrite."""
from pathlib import Path
import struct


def dns(response):
    header = struct.pack('!HHHHHH', 0x1234, 0x8180 if response else 0x0100, 1, int(response), 0, 0)
    question = b'\x03www\x07example\x03com\x00' + struct.pack('!HH', 1, 1)
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 1]) if response else b''
    return header + question + answer


def frame(response):
    payload = dns(response)
    src, dst = (bytes([192, 0, 2, 53]), bytes([192, 0, 2, 10])) if response else (bytes([192, 0, 2, 10]), bytes([192, 0, 2, 53]))
    sport, dport = (53, 53000) if response else (53000, 53)
    udp = struct.pack('!HHHH', sport, dport, len(payload) + 8, 0) + payload
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, src, dst)
    return bytes.fromhex('0200000000020200000000010800') + ip + udp


def main():
    path = Path(__file__).with_name('analysis-demo.pcap')
    with path.open('xb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, response in enumerate([False, True, False, False, True, True], 1):
            packet = frame(response)
            out.write(struct.pack('<IIII', index, 0, len(packet), len(packet)))
            out.write(packet)
    print(path)


if __name__ == '__main__':
    main()
