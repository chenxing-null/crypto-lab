/*
 * 可链接环签名（LSAG 形式）的 PBC 实现
 *
 * 环成员公钥 P_i = s_i * G；签名者用私钥 s_s 生成签名，并给出
 *   I = s_s * H_p(P_s || m)
 * 作为链接标签：同一签名者对同一消息的两次签名 I 相同；不同签名者或不同消息的 I 不同。
 *
 * 验证：从 c_0 出发依次计算
 *   L_i = r_i*G + c_i*P_i
 *   R_i = r_i*H_p(P_i||m) + c_i*I
 *   c_{i+1} = H(m, L_i, R_i)
 * 走完一圈后应有 c_n == c_0。
 */

#include <pbc/pbc.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TYPEA_PARAMS                                           \
    "type a\n"                                                 \
    "q 87807107996633125224377819847540498158068831994142082"  \
    "1102865339926647563088022295707862517942266222142315585"  \
    "8769582317459277713367317481324925129998224791\n"         \
    "h 12016012264891146079388821366740534204802954401251311"  \
    "822919615131047207289359704531102844802183906537786776\n" \
    "r 730750818665451621361119245571504901405976559617\n"     \
    "exp2 159\n"                                               \
    "exp1 107\n"                                               \
    "sign1 1\n"                                                \
    "sign0 1\n"

#define RING_SIZE 4

/* H(m, L, R) -> Zr */
static void hash_to_zr(element_t out, const char *msg, element_t L, element_t R) {
    unsigned char buf[4096];
    int off = 0;
    off += element_to_bytes(buf + off, L);
    off += element_to_bytes(buf + off, R);
    memcpy(buf + off, msg, strlen(msg));
    off += (int)strlen(msg);
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(buf, off, digest);
    element_from_hash(out, digest, SHA256_DIGEST_LENGTH);
}

/* H_p(P || m) -> G1 */
static void hash_to_g1(element_t out, element_t P, const char *msg) {
    unsigned char buf[2048];
    int off = element_to_bytes(buf, P);
    memcpy(buf + off, msg, strlen(msg));
    off += (int)strlen(msg);
    /* 先做 SHA-256，避免 element_from_hash 只取固定长度前缀而丢掉消息 */
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(buf, off, digest);
    element_from_hash(out, digest, SHA256_DIGEST_LENGTH);
}

static void print_short(const char *label, element_t e) {
    unsigned char buf[1024];
    int n = element_to_bytes(buf, e);
    int show = n < 8 ? n : 8;
    printf("%s", label);
    for (int i = 0; i < show; i++) printf("%02x", buf[i]);
    printf("...\n");
}

typedef struct {
    element_t I;
    element_t c0;
    element_t r[RING_SIZE];
} signature_t;

static void sign_message(signature_t *sig, element_t *P, element_t s_signer, int signer,
                         pairing_t pairing, element_t G, const char *msg) {
    int n = RING_SIZE;
    element_t Hp[RING_SIZE], c[RING_SIZE], alpha, L, R, Li, Ri, t;

    for (int i = 0; i < n; i++) {
        element_init_G1(Hp[i], pairing);
        hash_to_g1(Hp[i], P[i], msg);
        element_init_Zr(c[i], pairing);
        element_init_Zr(sig->r[i], pairing);
    }
    element_init_G1(sig->I, pairing);
    element_init_Zr(sig->c0, pairing);
    element_init_Zr(alpha, pairing);
    element_init_G1(L, pairing);
    element_init_G1(R, pairing);
    element_init_G1(Li, pairing);
    element_init_G1(Ri, pairing);
    element_init_G1(t, pairing);

    element_mul_zn(sig->I, Hp[signer], s_signer); /* I = s_s * Hp(P_s||m) */

    element_random(alpha);
    element_mul_zn(L, G, alpha);          /* L = alpha*G */
    element_mul_zn(R, Hp[signer], alpha); /* R = alpha*Hp_s */

    hash_to_zr(c[(signer + 1) % n], msg, L, R);

    for (int k = 1; k < n; k++) {
        int i = (signer + k) % n;
        int next = (i + 1) % n;
        element_random(sig->r[i]);
        element_mul_zn(Li, G, sig->r[i]);      /* r_i*G */
        element_mul_zn(t, P[i], c[i]);         /* c_i*P_i */
        element_add(Li, Li, t);                /* L_i */
        element_mul_zn(Ri, Hp[i], sig->r[i]);  /* r_i*Hp_i */
        element_mul_zn(t, sig->I, c[i]);       /* c_i*I */
        element_add(Ri, Ri, t);                /* R_i */
        hash_to_zr(c[next], msg, Li, Ri);
    }

    /* r_s = alpha - c_s * s_s mod q */
    element_t ztmp;
    element_init_Zr(ztmp, pairing);
    element_mul(ztmp, c[signer], s_signer);
    element_sub(sig->r[signer], alpha, ztmp);
    element_clear(ztmp);
    element_set(sig->c0, c[0]);

    for (int i = 0; i < n; i++) {
        element_clear(Hp[i]);
        element_clear(c[i]);
    }
    element_clear(alpha);
    element_clear(L);
    element_clear(R);
    element_clear(Li);
    element_clear(Ri);
    element_clear(t);
}

static int verify_message(signature_t *sig, element_t *P, pairing_t pairing, element_t G, const char *msg) {
    int n = RING_SIZE;
    element_t Hp[RING_SIZE], ccur, cnext, L, R, Ri, t;

    for (int i = 0; i < n; i++) {
        element_init_G1(Hp[i], pairing);
        hash_to_g1(Hp[i], P[i], msg);
    }
    element_init_Zr(ccur, pairing);
    element_init_Zr(cnext, pairing);
    element_init_G1(L, pairing);
    element_init_G1(R, pairing);
    element_init_G1(Ri, pairing);
    element_init_G1(t, pairing);

    element_set(ccur, sig->c0);
    for (int i = 0; i < n; i++) {
        element_mul_zn(L, G, sig->r[i]);
        element_mul_zn(t, P[i], ccur);
        element_add(L, L, t);
        element_mul_zn(R, Hp[i], sig->r[i]);
        element_mul_zn(Ri, sig->I, ccur);
        element_add(R, R, Ri);
        hash_to_zr(cnext, msg, L, R);
        element_set(ccur, cnext);
    }

    int ok = (element_cmp(ccur, sig->c0) == 0);
    for (int i = 0; i < n; i++) element_clear(Hp[i]);
    element_clear(ccur);
    element_clear(cnext);
    element_clear(L);
    element_clear(R);
    element_clear(Ri);
    element_clear(t);
    return ok;
}

int main(void) {
    pairing_t pairing;
    pairing_init_set_buf(pairing, TYPEA_PARAMS, strlen(TYPEA_PARAMS));
    if (!pairing_is_symmetric(pairing)) {
        fprintf(stderr, "only symmetric pairing is supported\n");
        return 1;
    }
    srand((unsigned)time(NULL));

    element_t G, s[RING_SIZE], P[RING_SIZE];
    element_init_G1(G, pairing);
    element_random(G);
    for (int i = 0; i < RING_SIZE; i++) {
        element_init_Zr(s[i], pairing);
        element_init_G1(P[i], pairing);
        element_random(s[i]);
        element_mul_zn(P[i], G, s[i]);
    }

    const char *msg = "sign this message";
    int signer = rand() % RING_SIZE;

    printf("=== 可链接环签名（LSAG, PBC Type-A）===\n");
    printf("环大小: %d\n", RING_SIZE);
    printf("消息: %s\n\n", msg);

    signature_t sig1, sig2, sig3;
    sign_message(&sig1, P, s[signer], signer, pairing, G, msg);
    printf("[1] 生成签名（真实签名者: 成员%d，验证者不应能区分）\n", signer);
    print_short("    c0 = ", sig1.c0);
    print_short("    I  = ", sig1.I);

    int ok = verify_message(&sig1, P, pairing, G, msg);
    printf("[2] 验证签名: %s\n", ok ? "成功" : "失败");

    int bad = verify_message(&sig1, P, pairing, G, "another message");
    printf("[3] 用错误消息验证: %s\n", bad ? "错误地通过" : "按预期失败");

    sign_message(&sig2, P, s[signer], signer, pairing, G, msg);
    int same = (element_cmp(sig1.I, sig2.I) == 0);
    printf("[4] 同一签名者再次签名同一消息: I %s（可链接）\n", same ? "相同" : "不同");

    int other = (signer + 1) % RING_SIZE;
    sign_message(&sig3, P, s[other], other, pairing, G, msg);
    int diff = (element_cmp(sig1.I, sig3.I) != 0);
    printf("[5] 换成另一位签名者: I %s（不可链接到前者）\n", diff ? "不同" : "相同");

    signature_t sig4;
    sign_message(&sig4, P, s[signer], signer, pairing, G, "another message");
    printf("[6] 同一签名者签不同消息: I %s（按消息区分）\n",
           element_cmp(sig1.I, sig4.I) != 0 ? "不同" : "相同");
    printf("[7] 签名2 验证: %s，签名3 验证: %s\n",
           verify_message(&sig2, P, pairing, G, msg) ? "成功" : "失败",
           verify_message(&sig3, P, pairing, G, msg) ? "成功" : "失败");

    return 0;
}
