from Crypto.Util.number import getPrime, GCD
import hashlib

######### 生成公共参数
p = getPrime(1024); q = getPrime(1024)
n = p * q
phi = (p - 1) * (q - 1)
e = 65537
# 验证公钥 (n, e)
assert GCD(e, phi) == 1
# 签名私钥 d
d = pow(e, -1, phi)
######### 签名
message = b'Hello, RSA Sign.'
m = hashlib.sha256(message).hexdigest()
# print(type(m)) str
m = int(m, 16)
s = pow(m, d, n)
########## 验签
flag = hashlib.sha256(message).hexdigest() == hex(pow(s, e, n))[2:]
print(f"Verify:{"Successfully!" if flag else "Faild."}") # Verify:Successfully!