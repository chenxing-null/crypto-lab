import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.normpath(os.path.join(HERE, "..", "docs", "images"))
g = list(csv.DictReader(open(os.path.join(HERE, "gcm.csv"), encoding="utf-8-sig")))
t = list(csv.DictReader(open(os.path.join(HERE, "tls.csv"), encoding="utf-8-sig")))

fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.2), dpi=150)
sizes = [int(r["size"]) for r in g]
a1.plot(sizes, [float(r["custom_mb_s"]) for r in g], "o-", label="custom (AES-NI + table GHASH)")
a1.plot(sizes, [float(r["openssl_mb_s"]) for r in g], "s-", label="OpenSSL")
a1.set_xscale("log"); a1.set_xlabel("buffer size (bytes)"); a1.set_ylabel("MB/s")
a1.set_title("AES-128-GCM throughput"); a1.grid(True, which="both", ls=":", alpha=.4); a1.legend(fontsize=7)

modes = [r["mode"] for r in t]
vals = [float(r["throughput_mb_s"]) for r in t]
bars = a2.bar(modes, vals, color=["#2E86AB", "#F18F01"])
for b, v in zip(bars, vals):
    a2.text(b.get_x()+b.get_width()/2, v*1.01, f"{v:.0f}", ha="center", va="bottom", fontsize=8)
a2.set_ylabel("MB/s"); a2.set_title("TLS 1.3 bulk transfer (32 MB)")
fig.tight_layout(); fig.savefig(os.path.join(IMG, "overview.png"))
print("saved")
