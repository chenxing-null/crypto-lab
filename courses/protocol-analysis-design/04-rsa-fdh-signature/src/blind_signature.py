"""盲签名演示：用户把消息盲化后交给签名者，签名者看不到原文，用户解盲后得到有效签名。

这是教学用的教科书式 RSA 盲签名（无填充），实际系统应使用标准化的盲签名方案。
"""

import random
from hashlib import sha256
from math import gcd

from Crypto.PublicKey import RSA
from Crypto.Util.number import inverse

key = RSA.generate(2048)
n, e, d = key.n, key.e, key.d

message = b"vote: Alice"
digest = sha256(message).digest()
m = int.from_bytes(digest, "big") % n

# 用户选取盲化因子 r，要求 gcd(r, n) = 1
rng = random.SystemRandom()
r = rng.randrange(2, n)
while gcd(r, n) != 1:
    r = rng.randrange(2, n)

# 盲化：m' = m * r^e mod n
m_blind = (m * pow(r, e, n)) % n
print(f"[1] 消息 m        = {m:#x}"[:40] + "...")
print(f"[2] 盲化因子 r    = {r:#x}"[:40] + "...")
print(f"[3] 盲化消息 m'   = {m_blind:#x}"[:40] + "...")

# 签名者对盲化消息签名：s' = (m')^d mod n（它看不到 m）
s_blind = pow(m_blind, d, n)
print(f"[4] 盲签名 s'     = {s_blind:#x}"[:40] + "...")

# 用户解盲：s = s' * r^{-1} mod n
s = (s_blind * inverse(r, n)) % n
print(f"[5] 解盲后签名 s  = {s:#x}"[:40] + "...")

# 任何人都可以用公钥验证：s^e == m (mod n)
ok = pow(s, e, n) == m
print(f"[6] 验签结果      = {'Successfully!' if ok else 'Failed.'}")

# 篡改检测：改一个比特后签名应失效
m_bad = m ^ 1
print(f"[7] 篡改后验签    = {'Successfully!' if pow(s, e, n) == m_bad else 'Failed (detected).'}")
