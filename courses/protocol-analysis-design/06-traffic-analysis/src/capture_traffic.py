"""流量探针：在环回接口上采集正常 Web 流量与一次 SYN Flood 攻击流量。

用法（WSL/Linux，需要 scapy 与 root）：
    python3 capture_traffic.py normal
    python3 capture_traffic.py attack

输出与课程实验中的字段一致（frame.len / ip.* / tcp.* / label），
分别写入 data/normal.csv 与 data/attack.csv。
"""

import csv
import os
import socket
import struct
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from scapy.all import Ether, IP, TCP, AsyncSniffer, get_if_list, send

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")

COLUMNS = [
    "frame.encap_type", "frame.len", "frame.protocols",
    "ip.hdr_len", "ip.len", "ip.flags.rb", "ip.flags.df", "ip.flags.mf",
    "ip.frag_offset", "ip.ttl", "ip.proto", "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport", "tcp.len", "tcp.ack",
    "tcp.flags.res", "tcp.flags.ns", "tcp.flags.cwr", "tcp.flags.ecn",
    "tcp.flags.urg", "tcp.flags.ack", "tcp.flags.push", "tcp.flags.reset",
    "tcp.flags.syn", "tcp.flags.fin", "tcp.window_size", "tcp.time_delta",
    "label",
]


def pick_iface():
    """WSL 的环回抓包接口通常叫 loopback0，原生 Linux 叫 lo。"""
    for name in ("loopback0", "lo"):
        if name in get_if_list():
            return name
    raise RuntimeError("找不到环回接口（lo / loopback0）")


def extract(pkt, last_time):
    """把一个数据包转换成一行特征；时间增量按五元组分别计算。"""
    row = {c: 0 for c in COLUMNS}
    row["frame.encap_type"] = 1
    row["frame.len"] = len(pkt)
    layers = []
    if Ether in pkt:
        layers.append("ether")
    if IP in pkt:
        layers.append("ip")
    if TCP in pkt:
        layers.append("tcp")
    row["frame.protocols"] = ":".join(layers)

    if IP in pkt:
        ip = pkt[IP]
        row["ip.hdr_len"] = ip.ihl * 4
        row["ip.len"] = ip.len
        row["ip.ttl"] = ip.ttl
        row["ip.proto"] = ip.proto
        row["ip.src"] = ip.src
        row["ip.dst"] = ip.dst
        row["ip.frag_offset"] = ip.frag
        flags = str(ip.flags)
        row["ip.flags.rb"] = 1 if "?" in flags else 0
        row["ip.flags.df"] = 1 if "DF" in flags else 0
        row["ip.flags.mf"] = 1 if "MF" in flags else 0

    if TCP in pkt:
        tcp = pkt[TCP]
        row["tcp.srcport"] = tcp.sport
        row["tcp.dstport"] = tcp.dport
        row["tcp.len"] = len(tcp.payload)
        row["tcp.ack"] = tcp.ack
        row["tcp.window_size"] = tcp.window
        f = str(tcp.flags)
        row["tcp.flags.fin"] = 1 if "F" in f else 0
        row["tcp.flags.syn"] = 1 if "S" in f else 0
        row["tcp.flags.reset"] = 1 if "R" in f else 0
        row["tcp.flags.push"] = 1 if "P" in f else 0
        row["tcp.flags.ack"] = 1 if "A" in f else 0
        row["tcp.flags.urg"] = 1 if "U" in f else 0
        row["tcp.flags.ecn"] = 1 if "E" in f else 0
        row["tcp.flags.cwr"] = 1 if "C" in f else 0

        flow = (row["ip.src"], row["ip.dst"], row["tcp.srcport"], row["tcp.dstport"])
        now = float(pkt.time)
        row["tcp.time_delta"] = now - last_time[flow] if flow in last_time else 0.0
        last_time[flow] = now

    return row


def capture(iface, label, generate, outfile, dedupe=False):
    last_time = {}
    sniffer = AsyncSniffer(iface=iface, store=True)
    sniffer.start()
    time.sleep(0.6)          # 等抓包线程就绪
    generate()
    time.sleep(0.3)
    packets = sniffer.stop() or []

    rows = []
    seen = set()
    for p in packets:
        if IP not in p:
            continue
        if dedupe:
            key = (p[IP].id, p[TCP].seq if TCP in p else None)
            if key in seen:
                continue
            seen.add(key)
        rows.append(extract(p, last_time))
    for r in rows:
        r["label"] = label

    os.makedirs(os.path.dirname(outfile), exist_ok=True)
    with open(outfile, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[+] {label}: captured {len(rows)} packets -> {outfile}")


class PageHandler(BaseHTTPRequestHandler):
    """返回一个约 8 KB 的页面，产生可分析的数据包。"""

    def do_GET(self):
        body = (b"<html><body><h1>traffic probe</h1>" + b"x" * 7900 + b"</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def gen_normal():
    server = HTTPServer(("127.0.0.1", 8010), PageHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(0.2)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(40):
        try:
            opener.open("http://127.0.0.1:8010/", timeout=2).read()
        except Exception as exc:  # 服务器刚启动时允许少量失败
            print("request failed:", exc)
    server.shutdown()


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _build_syn(src="127.0.0.1", dst="127.0.0.1", sport=40000, dport=9, window=8192):
    """手工构造一个 SYN 报文，循环发送同一份字节流，避免 scapy 的逐包开销。"""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x02, window, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", _checksum(pseudo + tcp)) + tcp[18:]
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0x4000, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return ip + tcp


def gen_attack():
    # 固定源端口 + 固定窗口，模拟硬编码参数的泛洪工具
    pkt = _build_syn()
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    for _ in range(12000):
        s.sendto(pkt, ("127.0.0.1", 0))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
    iface = pick_iface()
    if mode == "normal":
        capture(iface, "normal", gen_normal, os.path.join(DATA, "normal.csv"))
    elif mode == "attack":
        # 原始 SYN 报文在本机走 lo 接口，回环 0 上只能看到 RST 响应
        capture("lo", "attack", gen_attack, os.path.join(DATA, "attack.csv"))
    else:
        raise SystemExit("usage: capture_traffic.py [normal|attack]")


if __name__ == "__main__":
    main()
