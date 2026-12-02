/*
 * rsa_mont.cpp -- 实验六：RSA 模幂的优化实现
 *
 * 对比三条路径（同一把 2048 位密钥）：
 *   1) baseline : 2048 位私钥指数 d，逐位平方-乘 + 32 limb 蒙哥马利
 *   2) crt      : 1024 位 CRT 指数 dp/dq + 4 位固定窗口 + 16 limb 蒙哥马利（串行）
 *   3) crt+mt   : 同上，p、q 两路模幂用两个线程并行
 *
 * 所有大数运算用 unsigned __int128 实现，可移植到 GCC/MinGW。
 */
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <chrono>
#include <thread>
#include <vector>

#include "rsa_key.h"

typedef unsigned __int128 u128;

/* ---------------- 固定长度大数 ---------------- */

template <int N>
struct bn {
    uint64_t l[N];
};

typedef bn<16> bn1024;
typedef bn<32> bn2048;

template <int N>
static bn<N> bn_zero()
{
    bn<N> r;
    memset(&r, 0, sizeof(r));
    return r;
}

template <int N>
static bool bn_ge(const bn<N> &a, const bn<N> &b)
{
    for (int i = N - 1; i >= 0; i--) {
        if (a.l[i] != b.l[i])
            return a.l[i] > b.l[i];
    }
    return true;   /* equal */
}

template <int N>
static void bn_sub(bn<N> &r, const bn<N> &a, const bn<N> &b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < N; i++) {
        u128 d = (u128)a.l[i] - b.l[i] - borrow;
        r.l[i] = (uint64_t)d;
        borrow = (d >> 64) & 1;
    }
}

template <int N>
static void bn_shift_left1(bn<N> &a)
{
    uint64_t carry = 0;
    for (int i = 0; i < N; i++) {
        uint64_t nc = a.l[i] >> 63;
        a.l[i] = (a.l[i] << 1) | carry;
        carry = nc;
    }
}

/* ---------------- 十六进制解析 / 输出 ---------------- */

template <int N>
static void hex_to_bn(const char *hex, bn<N> &r)
{
    memset(&r, 0, sizeof(r));
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
        hex += 2;
    int len = (int)strlen(hex);
    int limb = 0, shift = 0;
    for (int i = len - 1; i >= 0 && limb < N; i--) {
        char c = hex[i];
        uint64_t v = (c >= '0' && c <= '9') ? (uint64_t)(c - '0')
                   : (c >= 'a' && c <= 'f') ? (uint64_t)(c - 'a' + 10)
                                            : (uint64_t)(c - 'A' + 10);
        r.l[limb] |= v << (shift * 4);
        if (++shift == 16) { shift = 0; limb++; }
    }
}

template <int N>
static void bn_to_hex(const bn<N> &a, char *out)
{
    char *p = out;
    int start = N - 1;
    while (start > 0 && a.l[start] == 0)
        start--;
    p += sprintf(p, "0x%llx", (unsigned long long)a.l[start]);
    for (int i = start - 1; i >= 0; i--)
        p += sprintf(p, "%016llx", (unsigned long long)a.l[i]);
}

/* ---------------- 蒙哥马利乘法（SOS） ---------------- */

template <int N>
static uint64_t compute_n0(uint64_t n0)
{
    uint64_t x = 1;
    for (int i = 0; i < 6; i++)
        x = x * (2 - n0 * x);
    return ~x + 1;   /* -N^-1 mod 2^64 */
}

template <int N>
static bn<N> mont_mul(const bn<N> &a, const bn<N> &b,
                      const bn<N> &n, uint64_t n0)
{
    uint64_t T[2 * N + 2];
    memset(T, 0, sizeof(T));

    /* 乘法 */
    for (int i = 0; i < N; i++) {
        u128 carry = 0;
        for (int j = 0; j < N; j++) {
            u128 cur = (u128)a.l[i] * b.l[j] + T[i + j] + carry;
            T[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        int k = i + N;
        u128 cur = (u128)T[k] + carry;
        T[k] = (uint64_t)cur;
        if (cur >> 64)
            T[k + 1]++;
    }

    /* 约简 */
    for (int i = 0; i < N; i++) {
        uint64_t m = T[i] * n0;
        u128 carry = 0;
        for (int j = 0; j < N; j++) {
            u128 cur = (u128)m * n.l[j] + T[i + j] + carry;
            T[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        int k = i + N;
        u128 cur = (u128)T[k] + carry;
        T[k] = (uint64_t)cur;
        while (cur >> 64) {
            k++;
            cur = (u128)T[k] + 1;
            T[k] = (uint64_t)cur;
        }
    }

    bn<N> r;
    for (int i = 0; i < N; i++)
        r.l[i] = T[N + i];
    if (T[2 * N] != 0)
        bn_sub(r, r, n);
    else if (bn_ge(r, n))
        bn_sub(r, r, n);
    return r;
}

/* R^2 mod N：从 1 出发左移 2*N*64 位并取模 */
template <int N>
static bn<N> compute_RR(const bn<N> &n)
{
    bn<N> r = bn_zero<N>();
    r.l[0] = 1;
    for (int i = 0; i < 2 * N * 64; i++) {
        uint64_t carry = r.l[N - 1] >> 63;
        bn_shift_left1(r);
        if (carry || bn_ge(r, n))
            bn_sub(r, r, n);
    }
    return r;
}

/* ---------------- 模幂 ---------------- */

/* 逐位平方-乘（基线用法） */
template <int N>
static bn<N> mod_exp_bits(const bn<N> &base, const bn<N> &exp,
                          const bn<N> &n, uint64_t n0, const bn<N> &RR)
{
    bn<N> one = bn_zero<N>();
    one.l[0] = 1;
    bn<N> base_m = mont_mul(base, RR, n, n0);
    bn<N> acc = mont_mul(one, RR, n, n0);

    int msb = -1;
    for (int i = N - 1; i >= 0 && msb < 0; i--) {
        if (exp.l[i])
            for (int b = 63; b >= 0; b--)
                if ((exp.l[i] >> b) & 1) { msb = i * 64 + b; break; }
    }
    for (int i = msb; i >= 0; i--) {
        acc = mont_mul(acc, acc, n, n0);
        if ((exp.l[i / 64] >> (i % 64)) & 1)
            acc = mont_mul(acc, base_m, n, n0);
    }
    return mont_mul(acc, one, n, n0);
}

/* 4 位固定窗口 */
template <int N>
static bn<N> mod_exp_win4(const bn<N> &base, const bn<N> &exp,
                          const bn<N> &n, uint64_t n0, const bn<N> &RR)
{
    bn<N> one = bn_zero<N>();
    one.l[0] = 1;
    bn<N> one_m = mont_mul(one, RR, n, n0);
    bn<N> base_m = mont_mul(base, RR, n, n0);

    bn<N> table[16];
    table[0] = one_m;
    for (int i = 1; i < 16; i++)
        table[i] = mont_mul(table[i - 1], base_m, n, n0);

    int msb = -1;
    for (int i = N - 1; i >= 0 && msb < 0; i--) {
        if (exp.l[i])
            for (int b = 63; b >= 0; b--)
                if ((exp.l[i] >> b) & 1) { msb = i * 64 + b; break; }
    }
    int top_nib = msb / 4;
    bn<N> acc = table[0];
    for (int k = top_nib; k >= 0; k--) {
        if (k != top_nib)
            for (int s = 0; s < 4; s++)
                acc = mont_mul(acc, acc, n, n0);
        int nib = 0;
        for (int b = 3; b >= 0; b--) {
            int bit = k * 4 + b;
            nib = (nib << 1) | ((bit <= msb) ? (int)((exp.l[bit / 64] >> (bit % 64)) & 1) : 0);
        }
        if (nib)
            acc = mont_mul(acc, table[nib], n, n0);
    }
    return mont_mul(acc, one, n, n0);
}

/* ---------------- 2048 位 -> 1024 位取模 ---------------- */

static bn1024 mod_2048_by_1024(const bn2048 &a, const bn1024 &m)
{
    bn1024 r = bn_zero<16>();
    for (int i = 2047; i >= 0; i--) {
        uint64_t bit = (a.l[i / 64] >> (i % 64)) & 1;
        uint64_t carry = r.l[15] >> 63;
        bn_shift_left1(r);
        r.l[0] |= bit;
        if (carry || bn_ge(r, m))
            bn_sub(r, r, m);
    }
    return r;
}

/* ---------------- CRT ---------------- */

struct CrtKey {
    bn2048 n;
    bn1024 p, q, dp, dq, qinv;
    uint64_t n0p, n0q;
    bn1024 RRp, RRq;
};

static CrtKey make_crt_key(const bn2048 &n, const bn1024 &p, const bn1024 &q,
                           const bn1024 &dp, const bn1024 &dq, const bn1024 &qinv)
{
    CrtKey k;
    k.n = n; k.p = p; k.q = q; k.dp = dp; k.dq = dq; k.qinv = qinv;
    k.n0p = compute_n0<16>(p.l[0]);
    k.n0q = compute_n0<16>(q.l[0]);
    k.RRp = compute_RR<16>(p);
    k.RRq = compute_RR<16>(q);
    return k;
}

static void crt_half(const bn1024 &base, const bn1024 &exp, const bn1024 &mod,
                     uint64_t n0, const bn1024 &RR, bn1024 &out)
{
    out = mod_exp_win4<16>(base, exp, mod, n0, RR);
}

/* m = mq + q * ((mp - mq) * qinv mod p) */
static bn2048 crt_combine(const CrtKey &k, const bn1024 &mp, const bn1024 &mq)
{
    bn1024 h;
    if (bn_ge(mp, mq))
        bn_sub(h, mp, mq);
    else {
        bn1024 t;
        bn_sub(t, mq, mp);
        /* h = p - t */
        bn1024 p_minus = k.p;
        bn_sub(h, p_minus, t);
    }
    /* h = h * qinv mod p  （借助蒙哥马利：h_m = h*R，乘 qinv_m = qinv*R） */
    bn1024 h_m = mont_mul<16>(h, k.RRp, k.p, k.n0p);
    bn1024 qinv_m = mont_mul<16>(k.qinv, k.RRp, k.p, k.n0p);
    bn1024 prod_m = mont_mul<16>(h_m, qinv_m, k.p, k.n0p);
    /* 还原：hh = prod_m * 1 = h*qinv mod p */
    bn1024 hh;
    bn1024 one = bn_zero<16>();
    one.l[0] = 1;
    hh = mont_mul<16>(prod_m, one, k.p, k.n0p);

    /* q * hh */
    bn2048 prod = bn_zero<32>();
    for (int i = 0; i < 16; i++) {
        if (!hh.l[i])
            continue;
        u128 carry = 0;
        for (int j = 0; j < 16; j++) {
            u128 cur = (u128)hh.l[i] * k.q.l[j] + prod.l[i + j] + carry;
            prod.l[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        int idx = i + 16;
        while (carry) {
            u128 cur = (u128)prod.l[idx] + (uint64_t)carry;
            prod.l[idx] = (uint64_t)cur;
            carry = cur >> 64;
            idx++;
        }
    }
    bn2048 m = prod;
    /* 低 16 limb 加 mq */
    u128 carry = 0;
    for (int i = 0; i < 16; i++) {
        u128 cur = (u128)m.l[i] + mq.l[i] + carry;
        m.l[i] = (uint64_t)cur;
        carry = cur >> 64;
    }
    for (int i = 16; carry && i < 32; i++) {
        u128 cur = (u128)m.l[i] + carry;
        m.l[i] = (uint64_t)cur;
        carry = cur >> 64;
    }
    if (bn_ge(m, k.n))
        bn_sub(m, m, k.n);
    return m;
}

/* ---------------- 专用平方（利用对称性，乘法次数约减半） ---------------- */

template <int N>
static bn<N> mont_sqr(const bn<N> &a, const bn<N> &n, uint64_t n0)
{
    uint64_t T[2 * N + 2];
    memset(T, 0, sizeof(T));

    for (int i = 0; i < N; i++) {
        /* 对角项 a[i]^2 */
        u128 p = (u128)a.l[i] * a.l[i];
        uint64_t lo = (uint64_t)p, hi = (uint64_t)(p >> 64);
        int k = 2 * i;
        u128 cur = (u128)T[k] + lo;
        T[k] = (uint64_t)cur;
        uint64_t c = (uint64_t)(cur >> 64);
        cur = (u128)T[k + 1] + hi + c;
        T[k + 1] = (uint64_t)cur;
        c = (uint64_t)(cur >> 64);
        int idx = k + 2;
        while (c) {
            cur = (u128)T[idx] + c;
            T[idx] = (uint64_t)cur;
            c = (uint64_t)(cur >> 64);
            idx++;
        }

        /* 交叉项 2*a[i]*a[j]（只算上三角） */
        for (int j = i + 1; j < N; j++) {
            p = (u128)a.l[i] * a.l[j];
            lo = (uint64_t)p;
            hi = (uint64_t)(p >> 64);
            uint64_t vlo = lo << 1;
            uint64_t vhi = (hi << 1) | (lo >> 63);
            uint64_t vtop = hi >> 63;
            k = i + j;
            cur = (u128)T[k] + vlo;
            T[k] = (uint64_t)cur;
            c = (uint64_t)(cur >> 64);
            cur = (u128)T[k + 1] + vhi + c;
            T[k + 1] = (uint64_t)cur;
            c = (uint64_t)(cur >> 64);
            cur = (u128)T[k + 2] + vtop + c;
            T[k + 2] = (uint64_t)cur;
            c = (uint64_t)(cur >> 64);
            idx = k + 3;
            while (c) {
                cur = (u128)T[idx] + c;
                T[idx] = (uint64_t)cur;
                c = (uint64_t)(cur >> 64);
                idx++;
            }
        }
    }

    /* 与 mont_mul 相同的约简 */
    for (int i = 0; i < N; i++) {
        uint64_t m = T[i] * n0;
        u128 carry = 0;
        for (int j = 0; j < N; j++) {
            u128 cur = (u128)m * n.l[j] + T[i + j] + carry;
            T[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        int k = i + N;
        u128 cur = (u128)T[k] + carry;
        T[k] = (uint64_t)cur;
        while (cur >> 64) {
            k++;
            cur = (u128)T[k] + 1;
            T[k] = (uint64_t)cur;
        }
    }

    bn<N> r;
    for (int i = 0; i < N; i++)
        r.l[i] = T[N + i];
    if (T[2 * N] != 0)
        bn_sub(r, r, n);
    else if (bn_ge(r, n))
        bn_sub(r, r, n);
    return r;
}

/* ---------------- 滑动窗口（w = 5） ---------------- */

template <int N>
static int exp_bit(const bn<N> &e, int i)
{
    return (int)((e.l[i / 64] >> (i % 64)) & 1);
}

template <int N>
static bn<N> mod_exp_slide(const bn<N> &base, const bn<N> &exp,
                           const bn<N> &n, uint64_t n0, const bn<N> &RR)
{
    const int w = 5;
    bn<N> one = bn_zero<N>();
    one.l[0] = 1;
    bn<N> one_m = mont_mul(one, RR, n, n0);
    bn<N> base_m = mont_mul(base, RR, n, n0);

    int msb = -1;
    for (int i = N - 1; i >= 0 && msb < 0; i--)
        if (exp.l[i])
            for (int b = 63; b >= 0; b--)
                if ((exp.l[i] >> b) & 1) { msb = i * 64 + b; break; }

    if (msb < 0)
        return mont_mul(one_m, one, n, n0);

    int tbl_size = 1 << (w - 1);
    std::vector<bn<N>> tbl(tbl_size);
    tbl[0] = base_m;
    bn<N> base2 = mont_mul(base_m, base_m, n, n0);
    for (int i = 1; i < tbl_size; i++)
        tbl[i] = mont_mul(tbl[i - 1], base2, n, n0);

    bn<N> acc = one_m;
    int i = msb;
    while (i >= 0) {
        if (!exp_bit(exp, i)) {
            acc = mont_mul(acc, acc, n, n0);
            i--;
            continue;
        }
        int j = (i - w + 1 > 0) ? i - w + 1 : 0;
        while (!exp_bit(exp, j))
            j++;
        int L = i - j + 1;
        for (int k = 0; k < L; k++)
            acc = mont_mul(acc, acc, n, n0);
        int val = 0;
        for (int k = i; k >= j; k--)
            val = (val << 1) | exp_bit(exp, k);
        acc = mont_mul(acc, tbl[(val - 1) / 2], n, n0);
        i = j - 1;
    }
    return mont_mul(acc, one, n, n0);
}

/* ---------------- 优化版 CRT 单路 / 解密 ---------------- */

static void crt_half_opt(const bn1024 &base, const bn1024 &exp, const bn1024 &mod,
                         uint64_t n0, const bn1024 &RR, bn1024 &out)
{
    out = mod_exp_slide<16>(base, exp, mod, n0, RR);
}

static bn2048 rsa_decrypt_crt_serial_opt(const CrtKey &k, const bn2048 &c)
{
    bn1024 cp = mod_2048_by_1024(c, k.p);
    bn1024 cq = mod_2048_by_1024(c, k.q);
    bn1024 mp, mq;
    crt_half_opt(cp, k.dp, k.p, k.n0p, k.RRp, mp);
    crt_half_opt(cq, k.dq, k.q, k.n0q, k.RRq, mq);
    return crt_combine(k, mp, mq);
}

static bn2048 rsa_decrypt_crt_mt_opt(const CrtKey &k, const bn2048 &c)
{
    bn1024 cp = mod_2048_by_1024(c, k.p);
    bn1024 cq = mod_2048_by_1024(c, k.q);
    bn1024 mp, mq;
    std::thread t1([&] { crt_half_opt(cp, k.dp, k.p, k.n0p, k.RRp, mp); });
    crt_half_opt(cq, k.dq, k.q, k.n0q, k.RRq, mq);
    t1.join();
    return crt_combine(k, mp, mq);
}
static bn2048 rsa_decrypt_crt_serial(const CrtKey &k, const bn2048 &c)
{
    bn1024 cp = mod_2048_by_1024(c, k.p);
    bn1024 cq = mod_2048_by_1024(c, k.q);
    bn1024 mp, mq;
    crt_half(cp, k.dp, k.p, k.n0p, k.RRp, mp);
    crt_half(cq, k.dq, k.q, k.n0q, k.RRq, mq);
    return crt_combine(k, mp, mq);
}

static bn2048 rsa_decrypt_crt_mt(const CrtKey &k, const bn2048 &c)
{
    bn1024 cp = mod_2048_by_1024(c, k.p);
    bn1024 cq = mod_2048_by_1024(c, k.q);
    bn1024 mp, mq;
    std::thread t1([&] { crt_half(cp, k.dp, k.p, k.n0p, k.RRp, mp); });
    crt_half(cq, k.dq, k.q, k.n0q, k.RRq, mq);
    t1.join();
    return crt_combine(k, mp, mq);
}

/* 基线：2048 位 bit 级平方-乘 */
static bn2048 rsa_decrypt_bits(const bn2048 &c, const bn2048 &d,
                               const bn2048 &n, uint64_t n0, const bn2048 &RR)
{
    return mod_exp_bits<32>(c, d, n, n0, RR);
}

/* ---------------- 验证与基准 ---------------- */

static double now_ms()
{
    using namespace std::chrono;
    return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

int main()
{
    bn2048 N, E, D;
    bn1024 P, Q, DP, DQ, QINV;
    hex_to_bn<32>(N_HEX, N);
    hex_to_bn<32>(E_HEX, E);
    hex_to_bn<32>(D_HEX, D);
    hex_to_bn<16>(P_HEX, P);
    hex_to_bn<16>(Q_HEX, Q);
    hex_to_bn<16>(DP_HEX, DP);
    hex_to_bn<16>(DQ_HEX, DQ);
    hex_to_bn<16>(QINV_HEX, QINV);

    uint64_t n0 = compute_n0<32>(N.l[0]);
    bn2048 RR = compute_RR<32>(N);
    CrtKey ck = make_crt_key(N, P, Q, DP, DQ, QINV);

    /* 明文：小于 n 的固定值 */
    bn2048 M = bn_zero<32>();
    M.l[0] = 0x0123456789abcdefULL;
    M.l[1] = 0xfedcba9876543210ULL;
    M.l[2] = 0x1111222233334444ULL;
    M.l[3] = 0x5555666677778888ULL;

    /* 公钥加密：c = M^e mod n（e = 65537，逐位即可） */
    bn2048 C = mod_exp_bits<32>(M, E, N, n0, RR);

    printf("开始验证（同一把密钥的三条路径）...\n");
    bn2048 m_bits = rsa_decrypt_bits(C, D, N, n0, RR);
    bn2048 m_crt = rsa_decrypt_crt_serial(ck, C);
    bn2048 m_mt = rsa_decrypt_crt_mt(ck, C);
    bn2048 m_opt = rsa_decrypt_crt_serial_opt(ck, C);
    bn2048 m_opt_mt = rsa_decrypt_crt_mt_opt(ck, C);

    char h1[600], h2[600], h3[600], h4[600], h5[600], h6[600];
    bn_to_hex<32>(M, h1);
    bn_to_hex<32>(m_bits, h2);
    bn_to_hex<32>(m_crt, h3);
    bn_to_hex<32>(m_mt, h4);
    bn_to_hex<32>(m_opt, h5);
    bn_to_hex<32>(m_opt_mt, h6);

    bool ok = (strcmp(h1, h2) == 0) && (strcmp(h1, h3) == 0) && (strcmp(h1, h4) == 0)
              && (strcmp(h1, h5) == 0) && (strcmp(h1, h6) == 0);
    printf("  明文      : %s\n", h1);
    printf("  baseline  : %s  %s\n", h2, strcmp(h1, h2) == 0 ? "OK" : "FAIL");
    printf("  CRT(串行) : %s  %s\n", h3, strcmp(h1, h3) == 0 ? "OK" : "FAIL");
    printf("  CRT(并行) : %s  %s\n", h4, strcmp(h1, h4) == 0 ? "OK" : "FAIL");
    printf("  CRT+平方+滑窗      : %s  %s\n", h5, strcmp(h1, h5) == 0 ? "OK" : "FAIL");
    printf("  CRT+平方+滑窗+并行 : %s  %s\n", h6, strcmp(h1, h6) == 0 ? "OK" : "FAIL");
    if (!ok) {
        printf("验证失败\n");
        return 1;
    }
    printf("验证通过：五条路径结果一致\n\n");

    /* 基准：解密 */
    const int ROUNDS = 10;
    auto bench = [&](const char *name, auto fn) {
        fn();  /* warm-up */
        double t0 = now_ms();
        for (int i = 0; i < ROUNDS; i++)
            fn();
        double dt = (now_ms() - t0) / ROUNDS;
        printf("%-14s %9.2f ms/op\n", name, dt);
        return dt;
    };

    printf("解密基准（%d 次平均）:\n", ROUNDS);
    double t_bits = bench("baseline", [&] { rsa_decrypt_bits(C, D, N, n0, RR); });
    double t_crt = bench("CRT 串行", [&] { rsa_decrypt_crt_serial(ck, C); });
    double t_mt = bench("CRT 并行", [&] { rsa_decrypt_crt_mt(ck, C); });
    double t_opt = bench("CRT+滑窗", [&] { rsa_decrypt_crt_serial_opt(ck, C); });
    double t_opt_mt = bench("CRT+滑窗+并行", [&] { rsa_decrypt_crt_mt_opt(ck, C); });
    printf("\n相对 baseline: CRT = %.2fx, CRT+并行 = %.2fx, 优化版 = %.2fx, 优化版+并行 = %.2fx\n",
           t_bits / t_crt, t_bits / t_mt, t_bits / t_opt, t_bits / t_opt_mt);
    return 0;
}
