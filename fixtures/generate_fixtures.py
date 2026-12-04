#!/usr/bin/env python3
"""Build deterministic, synthetic protocol-analyzer demo captures (stdlib only)."""
import hashlib, json, socket, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent

def checksum(data):
    if len(data) & 1: data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data)//2), data))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def ip(src, dst, proto, payload, ident=1):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(payload), ident, 0x4000, 64, proto, 0, a, b)
    h = h[:10] + struct.pack('!H', checksum(h)) + h[12:]
    return h + payload

def eth(src, dst, typ, payload):
    return bytes.fromhex(dst.replace(':','')) + bytes.fromhex(src.replace(':','')) + struct.pack('!H',typ) + payload

A='02:00:00:00:00:01'; B='02:00:00:00:00:02'; C='02:00:00:00:00:03'
IP_A='192.0.2.10'; IP_B='198.51.100.20'; IP_C='203.0.113.53'
def tcp(src,dst,sport,dport,seq=100,flags=0x18,body=b''):
    h=struct.pack('!HHIIHHHH',sport,dport,seq,0,(5<<12)|flags,4096,0,0)
    return ip(src,dst,6,h+body)
def udp(src,dst,sport,dport,body=b''):
    h=struct.pack('!HHHH',sport,dport,8+len(body),0)
    return ip(src,dst,17,h+body)
def icmp():
    msg=bytearray(struct.pack('!BBHHH',8,0,0,0x1234,1)+b'ping')
    struct.pack_into('!H',msg,2,checksum(bytes(msg)))
    return ip(IP_A,IP_B,1,msg)
def arp():
    return struct.pack('!HHBBH6s4s6s4s',1,0x800,6,4,1,bytes.fromhex(A.replace(':','')),socket.inet_aton(IP_A),b'\0'*6,socket.inet_aton(IP_B))

def classic():
    frames=[
      (0,0,eth(B,'ff:ff:ff:ff:ff:ff',0x0806,arp())),
      (0,100000,eth(A,B,0x0800,icmp())),
      (0,200000,eth(A,B,0x0800,tcp(IP_A,IP_B,51514,80,flags=2))),
      (0,250000,eth(B,A,0x0800,tcp(IP_B,IP_A,80,51514,seq=900,flags=0x12))),
      (0,300000,eth(A,B,0x0800,tcp(IP_A,IP_B,51514,80,seq=101,body=b'GET / HTTP/1.0\r\n'))),
      (0,350000,eth(A,C,0x0800,udp(IP_A,IP_C,54000,53,b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'))),
      (0,400000,eth(B,A,0x0800,udp(IP_B,IP_A,5353,5353,b'mDNS-demo'))),
      (0,450000,eth(A,B,0x0800,tcp(IP_A,IP_B,51515,443,seq=300,flags=2))),
      (5,0,eth(C,A,0x0800,udp(IP_C,IP_A,123,53000,b'NTP-demo'))),
    ]
    out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for sec,usec,frame in frames: out += struct.pack('<IIII',sec,usec,len(frame),len(frame))+frame
    return bytes(out),frames

def block(kind, body):
    n=len(body)+12
    return struct.pack('<II',kind,n)+body+struct.pack('<I',n)
def opt(code,data): return struct.pack('<HH',code,len(data))+data+b'\0'*((-len(data))%4)
def section(byteorder='<'):
    return struct.pack('<IIIHHqI',0x0a0d0d0a,28,0x1a2b3c4d,1,0,-1,28)
def idb(link,snap=65535,tsres=None):
    opts=b'' if tsres is None else opt(9,bytes([tsres]))
    opts+=struct.pack('<HH',0,0)
    return block(1,struct.pack('<HHI',link,0,snap)+opts)
def epb(i,ts,frame,orig=None):
    hi,lo=ts>>32,ts&0xffffffff
    body=struct.pack('<IIIII',i,hi,lo,len(frame),len(frame) if orig is None else orig)+frame+b'\0'*((-len(frame))%4)
    return block(6,body)
def advanced():
    # Section 1: Ethernet, microsecond ticks. Duplicate timestamp then out of order.
    f1=eth(A,B,0x0800,icmp()); f2=eth(A,B,0x0800,udp(IP_A,IP_C,40000,53,b'dup-time'))
    s=section()+idb(1,tsres=6)+epb(0,2_000_000,f1)+epb(0,2_000_000,f2)+epb(0,1_500_000,eth(B,A,0x0800,tcp(IP_B,IP_A,443,51514,flags=0x10)))
    # Section 2: raw IPv4 interface with nanosecond ticks; frame is capture-truncated.
    raw=ip(IP_A,IP_B,17,struct.pack('!HHHH',33333,9999,28,0)+b'0123456789abcdef')
    s+=section()+idb(101,tsres=9)+epb(0,1_700_000_123,raw[:25],orig=len(raw))
    return s

if __name__=='__main__':
    p,frames=classic(); (HERE/'demo_traffic.pcap').write_bytes(p)
    q=advanced(); (HERE/'timeline_edge_cases.pcapng').write_bytes(q)
    manifest={'synthetic_only':True,'generator':'generate_fixtures.py','pcap':{'file':'demo_traffic.pcap','sha256':hashlib.sha256(p).hexdigest(),'packet_count':len(frames)},'pcapng':{'file':'timeline_edge_cases.pcapng','sha256':hashlib.sha256(q).hexdigest(),'packet_count':4},'addressing':'Documentation-only IPv4 ranges (RFC 5737), locally administered MAC addresses.'}
    (HERE/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(manifest,indent=2))
