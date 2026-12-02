# Experiment 6: Traffic Analysis of a Situational-Awareness System

> [简体中文](report.md) | **English**
>
> This experiment uses a Python probe to capture normal and attack traffic, extracts TCP/IP features
> and compares them in four views, then analyses TLS configuration risks with Nmap results.
> All run screenshots and charts come from actual runs; process screenshots are in the appendix.

## 1. Goals

1. analyse protocol security in a situational-awareness system with Wireshark / Nmap;
2. write a Python probe that extracts `frame / ip / tcp` features into CSV;
3. compare normal and attack traffic statistically to understand DDoS behaviour;
4. assess protocol version, cipher suites and forward secrecy from TLS scans.

## 2. Environment

- Windows 11 + WSL Ubuntu 24.04
- Capture: `scapy` (WSL, `/usr/bin/python3.12`), loopback `loopback0` / `lo`
- Analysis: Windows Python 3.12 (`pandas`, `matplotlib`, `seaborn`)
- Scanning: `nmap` + `ssl-enum-ciphers`, `openssl s_client`
- Scripts: Bash (`scripts/capture.sh`), PowerShell (`verify.ps1`)

## 3. Data and method

### 3.1 Probe

`src/capture_traffic.py` does two things:

1. **normal traffic** — starts a local HTTP server and issues 40 requests, recording
   `frame.len`, `ip.*`, `tcp.*` for every packet;
2. **attack traffic** — builds SYN packets by hand (fixed source port, fixed window 8192) and sends them
   in a tight raw-socket loop, mimicking a flood tool with hard-coded parameters.

The fields match the course experiment (`frame.encap_type`, `ip.ttl`, `tcp.flags.*`,
`tcp.window_size`, `tcp.time_delta`, `label`), and `tcp.time_delta` is computed per 5-tuple.

### 3.2 Merge and label

`src/merge_dataset.py` concatenates the two CSVs, sets `label=0` for normal and `label=1` for attack,
adds `payload_ratio = tcp.len / frame.len`, and writes `data/final_dataset.csv`.

### 3.3 Four views

`src/analyze_traffic.py` plots:

1. TCP payload length distribution (normal vs attack);
2. TCP flag counts (SYN / ACK / PUSH / RESET);
3. inter-arrival time (log scale);
4. TCP window size distribution.

![Pipeline](../docs/images/traffic-pipeline.png)

![Run output](../docs/images/runs/run-01-pipeline.png)

## 4. Original dataset analysis (course-provided attack data)

The course `dataset_attack.csv` has roughly 700k rows; together with 50 self-collected normal samples
the original run concluded (original screenshots in appendix figures 3–4):

| Observation | Conclusion |
|---|---|
| attack payload concentrated at 0 bytes | headers only, classic flood |
| ACK flag count close to 600k | ACK Flood: forged ACKs exhaust connection tables/CPU |
| inter-arrival compressed below milliseconds | automated/botnet rate |
| window size fixed to a few values | flood tools hard-code the window |

With only 50 normal samples against 700k attack rows, the blue curve is invisible — that is the real reason
the original report noted “the colours were not distinguished”: sample imbalance, not a plotting bug.

## 5. Local reproduction

Because the course dataset was not distributed with the report, this repository reproduces the same pipeline
locally: 1092 normal HTTP packets and 15613 SYN-flood packets, 16705 samples in total.

![Four-view analysis](../docs/images/security_analysis_report.png)

Local statistics:

| Metric | Normal | Attack |
|---|---|---|
| samples | 1092 | 15613 |
| mean `tcp.len` | 601.4 | 0.0 |
| zero-payload ratio | 70.5% | 100% |
| SYN ratio | 14.7% | 100% |
| distinct window sizes | 7 | 1 (fixed 8192) |
| median `tcp.time_delta` | 100 µs | 3 µs |

The four views agree with the original conclusions: the attack traffic is **zero-payload,
single-flag, fixed-window, microsecond-interval** machine traffic, while normal traffic carries data,
mixes ACK/PUSH, varies its window and has a more human rhythm.

The difference from the original data must also be stated: the original dataset was mostly ACK Flood,
whereas the local reproduction is a SYN flood, so the tallest bar is SYN rather than ACK.
The method is the same; the conclusion follows the attack type — which is exactly why traffic analysis
looks at several dimensions instead of one field.

## 6. Protocol scanning and configuration analysis

### 6.1 Local TLS service

Nmap against localhost initially reported 80/443/8080/8443 as `closed` (nothing listening).
After starting the TLS service from experiment 3, 8443 became `open` but was identified as `tcpwrapped`:
the port is open, yet access control wraps the service so the fingerprint cannot be obtained.
`openssl s_client` revealed the actual handshake:

```text
Protocol: TLSv1.3
Cipher suite: TLS_AES_128_GCM_SHA256
Key exchange: X25519MLKEM768 (X25519 + ML-KEM hybrid)
Certificate: 2048-bit RSA self-signed
```

The certificate directory was not prepared, so the handshake failed at certificate verification; the
ClientHello/ServerHello still show a modern version, suite and hybrid key exchange.

### 6.2 Baidu HTTPS scan

`nmap --script ssl-enum-ciphers` against `www.baidu.com` gives an overall grade **C** (the lowest):

- **protocols**: still supports SSLv3, TLSv1.0 and TLSv1.1;
- **suites**: RC4 and CBC suites, plus many `TLS_RSA_*` suites without forward secrecy;
- **preference**: `cipher preference: server`, but the ECDHE suites are not placed first,
  leaving room for downgrade to RSA suites;
- **TLS 1.3**: not enabled.

If the RSA private key were leaked, all past `TLS_RSA_*` sessions could be decrypted; under
“store now, decrypt later” quantum threats this risk grows over time. The fix is to enable TLS 1.3,
prefer ECDHE + AEAD, and gradually adopt post-quantum key exchange such as ML-KEM.

## 7. Conclusions

- traffic analysis works because of **multiple dimensions**: one field alone can mislead;
- the difference between normal and attack traffic is statistical, not a single threshold,
  so distributions are more informative than point values;
- scanning must distinguish “port open” from “service identifiable”: `tcpwrapped` means access control,
  not safety;
- large sites may still keep obsolete protocols and weak suites; version, suite preference and
  forward secrecy must be checked item by item.

## Appendix: process screenshots

Screenshots from the experiment (figures 1–9).

![Process screenshot 1](../docs/images/original/fig01.png)

![Process screenshot 2](../docs/images/original/fig02.png)

![Process screenshot 3](../docs/images/original/fig03.png)

![Process screenshot 4](../docs/images/original/fig04.png)

![Process screenshot 5](../docs/images/original/fig05.png)

![Process screenshot 6](../docs/images/original/fig06.png)

![Process screenshot 7](../docs/images/original/fig07.png)

![Process screenshot 8](../docs/images/original/fig08.png)

![Process screenshot 9](../docs/images/original/fig09.jpg)
