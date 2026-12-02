from pypbc import *
import hashlib
import os

def elem_bytes(e):
    # 旧版pypbc缺少to_bytes方法；使用str()进行稳定的序列化用于哈希计算
    return str(e).encode()

def zr_inv(pairing, x, r_int):
    # 在Zr群中计算x的模逆元
    return Element(pairing, Zr, pow(int(x), -1, r_int))

def gt_pow_positive(base, exp_int, r_int):
    """在GT群中计算base ** exp_int，使用模r的非负指数"""
    exp_mod = exp_int % r_int
    return base ** exp_mod

class BBS04:
    def __init__(self):
        # 双线性配对参数
        param_string = """type a
q 8780710799663312522437781984754049815806883199414208211028653399266475630880222957078625179422662221423155858769582317459277713367317481324925129998224791
h 12016012264891146079388821366740534204802954401251311822919615131047207289359704531102844802183906537786776
r 730750818665451621361119245571504901405976559617
exp2 159
exp1 107
sign1 1
sign0 1
"""
        # 初始化双线性配对
        params = Parameters(param_string=param_string)
        self.pairing = Pairing(params)
        s = str(params)
        self.r = int(s.split("r ")[1].split("\n")[0])

        # 系统生成元
        self.g1 = Element.random(self.pairing, G1)
        self.g2 = Element.random(self.pairing, G2)

        # 选择h ∈ G1
        self.h = Element.random(self.pairing, G1)

        # 打开者私钥xi1, xi2 (群管理员私钥)
        self.xi1 = Element.random(self.pairing, Zr)
        self.xi2 = Element.random(self.pairing, Zr)

        # 计算u, v使得 u^{xi1} = h 且 v^{xi2} = h
        # 即 u = h^{1/xi1}, v = h^{1/xi2}
        # 计算xi1, xi2在Zr中的逆元
        xi1_inv = Element(self.pairing, Zr, pow(int(self.xi1), -1, self.r))
        xi2_inv = Element(self.pairing, Zr, pow(int(self.xi2), -1, self.r))
        self.u = self.h ** xi1_inv
        self.v = self.h ** xi2_inv

        # 颁发者私钥gamma及其公钥 w = g2^gamma
        self.gamma = Element.random(self.pairing, Zr)
        self.w = self.g2 ** self.gamma

        # 存储用户：映射 姓名 -> (Ai, xi)
        self.users = {}
        print("✓ 系统初始化完成")

    def _zr_rand(self):
        # 备用随机数生成器
        return Element(self.pairing, Zr, int.from_bytes(hashlib.sha256(str(os.urandom(16)).encode()+b'0').digest(), 'big') % self.r)

    # 更好的随机数生成：使用Element.random（如果可用）
    def _zr_rand2(self):
        return Element.random(self.pairing, Zr)

    # -- 加入协议：创建用户私钥x和证书 Ai = g1^{1/(gamma + x)}
    def add_user(self, name):
        x = Element.random(self.pairing, Zr)
        denom = self.gamma + x
        denom_inv = zr_inv(self.pairing, denom, self.r)
        Ai = self.g1 ** denom_inv
        self.users[name] = (Ai, x)
        print(f"✓ 添加用户 {name}")
        return Ai, x

    # 哈希到Zr（挑战）：哈希输入字节并通过from_hash映射到Zr
    def H(self, *els):
        h = hashlib.sha256()
        for e in els:
            h.update(elem_bytes(e))
        digest = h.digest()
        return Element.from_hash(self.pairing, Zr, digest)

    # 完整签名算法（返回签名字典）
    def sign(self, name, M_bytes):
        if name not in self.users:
            raise ValueError("未知用户")
        Ai, xi = self.users[name]

        # 选择随机数alpha, beta
        alpha = Element.random(self.pairing, Zr)
        beta  = Element.random(self.pairing, Zr)

        # 计算 T1 = u^alpha, T2 = v^beta, T3 = Ai * h^{alpha+beta}
        T1 = self.u ** alpha
        T2 = self.v ** beta
        T3 = Ai * (self.h ** (alpha + beta))

        # 计算 delta1 = xi * alpha, delta2 = xi * beta
        delta1 = xi * alpha
        delta2 = xi * beta

        # 随机化因子 r_*
        r_alpha = Element.random(self.pairing, Zr)
        r_beta  = Element.random(self.pairing, Zr)
        r_x     = Element.random(self.pairing, Zr)
        r_delta1 = Element.random(self.pairing, Zr)
        r_delta2 = Element.random(self.pairing, Zr)

        # 计算承诺值
        R1 = self.u ** r_alpha
        R2 = self.v ** r_beta

        # 计算双线性配对
        e_T3_g2 = self.pairing.apply(T3, self.g2)
        e_h_w   = self.pairing.apply(self.h, self.w)
        e_h_g2  = self.pairing.apply(self.h, self.g2)

        # R3 = e(T3,g2)^{r_x} * e(h,w)^{-(r_alpha + r_beta)} * e(h,g2)^{-(r_delta1 + r_delta2)}
        # 通过转换为模r的正指数来避免GT群中的负指数
        r = self.r
        part1 = gt_pow_positive(e_T3_g2, int(r_x), r)
        neg1 = (-(int(r_alpha) + int(r_beta))) % r
        part2 = gt_pow_positive(e_h_w, neg1, r)
        neg2 = (-(int(r_delta1) + int(r_delta2))) % r
        part3 = gt_pow_positive(e_h_g2, neg2, r)
        R3 = part1 * part2 * part3

        # R4 = T1^{r_x} * u^{-r_delta1}
        u_inv = ~self.u
        R4 = (T1 ** int(r_x)) * (u_inv ** int(r_delta1))

        # R5 = T2^{r_x} * v^{-r_delta2}
        v_inv = ~self.v
        R5 = (T2 ** int(r_x)) * (v_inv ** int(r_delta2))

        # 计算挑战 c = H(M, T1, T2, T3, R1, R2, R3, R4, R5)
        c = self.H(M_bytes, T1, T2, T3, R1, R2, R3, R4, R5)

        # 计算响应值
        s_alpha = r_alpha + c * alpha
        s_beta  = r_beta  + c * beta
        s_x     = r_x     + c * xi
        s_delta1 = r_delta1 + c * delta1
        s_delta2 = r_delta2 + c * delta2

        sig = {
            'T1': T1, 'T2': T2, 'T3': T3,
            'c': c,
            's_alpha': s_alpha, 's_beta': s_beta,
            's_x': s_x, 's_delta1': s_delta1, 's_delta2': s_delta2
        }
        return sig

    # 验证算法（精确匹配论文中的方程）
    def verify(self, M_bytes, sig):
        r = self.r
        pairing = self.pairing
        T1 = sig['T1']; T2 = sig['T2']; T3 = sig['T3']; c = sig['c']
        s_alpha = sig['s_alpha']; s_beta = sig['s_beta']; s_x = sig['s_x']
        s_delta1 = sig['s_delta1']; s_delta2 = sig['s_delta2']

        # 重新计算承诺值
        # R1' = u^{s_alpha} * T1^{-c}
        T1_inv = ~T1
        R1p = (self.u ** s_alpha) * (T1_inv ** int(c))

        # R2' = v^{s_beta} * T2^{-c}
        T2_inv = ~T2
        R2p = (self.v ** s_beta) * (T2_inv ** int(c))

        # R4' = T1^{s_x} * u^{-s_delta1}
        u_inv = ~self.u
        R4p = (T1 ** s_x) * (u_inv ** int(s_delta1))

        # R5' = T2^{s_x} * v^{-s_delta2}
        v_inv = ~self.v
        R5p = (T2 ** s_x) * (v_inv ** int(s_delta2))

        # R3' = e(T3,g2)^{s_x} * e(h,w)^{-(s_alpha + s_beta)} * e(h,g2)^{-(s_delta1 + s_delta2)} * ( e(T3,w)/e(g1,g2) )^{c}
        e_T3_g2 = pairing.apply(T3, self.g2)
        e_h_w   = pairing.apply(self.h, self.w)
        e_h_g2  = pairing.apply(self.h, self.g2)
        e_T3_w  = pairing.apply(T3, self.w)
        e_g1_g2 = pairing.apply(self.g1, self.g2)

        # 使用正GT指数计算各部分
        part_T3 = gt_pow_positive(e_T3_g2, int(s_x), r)
        exp_neg_ab = (-(int(s_alpha) + int(s_beta))) % r
        part_h_w = gt_pow_positive(e_h_w, exp_neg_ab, r)
        exp_neg_d = (-(int(s_delta1) + int(s_delta2))) % r
        part_h_g2 = gt_pow_positive(e_h_g2, exp_neg_d, r)

        # (e(T3,w)/e(g1,g2))^c = e(T3,w)^c * e(g1,g2)^{-c}
        part1 = gt_pow_positive(e_T3_w, int(c), r)
        part2 = gt_pow_positive(e_g1_g2, (r - (int(c) % r)) % r, r)
        extra = part1 * part2

        R3p = part_T3 * part_h_w * part_h_g2 * extra

        # 重新计算挑战 c' = H(M, T1, T2, T3, R1p, R2p, R3p, R4p, R5p)
        c_prime = self.H(M_bytes, T1, T2, T3, R1p, R2p, R3p, R4p, R5p)
        ok = (int(c_prime) == int(c))
        return ok

    # 打开算法：使用打开者主私钥(xi1, xi2)恢复Ai并匹配用户
    def open(self, sig):
        T1 = sig['T1']; T2 = sig['T2']; T3 = sig['T3']
        # 计算 A' = T3 / (T1^{xi1} * T2^{xi2})
        # 使用G1群除法（乘以逆元）
        denom = (T1 ** self.xi1) * (T2 ** self.xi2)
        denom_inv = ~denom
        A_rec = T3 * denom_inv

        for name, (Ai, xi) in self.users.items():
            if str(Ai) == str(A_rec):
                return name
        return None

def demo():
    print("----------------------------------------- BBS04 演示 -----------------------------------------")
    bbs = BBS04()
    bbs.add_user("Alice")
    bbs.add_user("Bob")
    bbs.add_user("Charlie")
    bbs.add_user("Dave")
    bbs.add_user("Eve")
    bbs.add_user("Frank")
    # 即使我们知道仍有很多事情令人畏惧，翻山越岭后，才知晓自己能够做到
    msg = b"Although we know there's much to fear, We were moving mountains long before we knew we could."
    sig = bbs.sign("Dave", msg)
    print("验证结果 =", bbs.verify(msg, sig))
    print("打开结果 =", bbs.open(sig))

if __name__ == "__main__":
    demo()