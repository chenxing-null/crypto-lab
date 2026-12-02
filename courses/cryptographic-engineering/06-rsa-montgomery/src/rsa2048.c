#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <ctype.h>
#include <windows.h>
#include <intrin.h> // MSVC 内部指令集

#pragma intrinsic(_umul128)
#pragma intrinsic(_addcarry_u64)
#pragma intrinsic(_subborrow_u64)

#define RSA_BITS 2048
#define WORD_SIZE 64
#define BN_WORDS (RSA_BITS / WORD_SIZE) // 32 words
#define KEY_BYTES (RSA_BITS / 8)        // 256字节
#define MAX_PLAINTEXT_SIZE (KEY_BYTES - 11)

typedef struct
{
    uint64_t limbs[BN_WORDS];
} bn_t;

// 高精度计时器
typedef struct
{
    LARGE_INTEGER start;
    LARGE_INTEGER end;
    LARGE_INTEGER freq;
} Timer;

void timer_start(Timer *t)
{
    QueryPerformanceFrequency(&t->freq);
    QueryPerformanceCounter(&t->start);
}

double timer_stop(Timer *t)
{
    QueryPerformanceCounter(&t->end);
    return (double)(t->end.QuadPart - t->start.QuadPart) * 1000.0 / t->freq.QuadPart;
}

// 界面与辅助函数

void setConsoleColor(WORD color)
{
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hConsole, color);
}

void resetConsoleColor()
{
    setConsoleColor(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
}

void print_mask()
{
    setConsoleColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    printf("\n");
    printf("    ██████╗██╗  ██╗███████╗███╗   ██╗██╗  ██╗██╗███╗   ██╗ ██████╗ \n");
    printf("   ██╔════╝██║  ██║██╔════╝████╗  ██║╚██╗██╔╝██║████╗  ██║██╔════╝ \n");
    printf("   ██║     ███████║█████╗  ██╔██╗ ██║ ╚███╔╝ ██║██╔██╗ ██║██║  ███╗\n");
    printf("   ██║     ██╔══██║██╔══╝  ██║╚██╗██║ ██╔██╗ ██║██║╚██╗██║██║   ██║\n");
    printf("   ╚██████╗██║  ██║███████╗██║ ╚████║██╔╝ ██╗██║██║ ╚████║╚██████╔╝\n");
    printf("    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ \n");
    printf("\n");
    resetConsoleColor();
}

// 大整数比较函数
int bn_ge(const bn_t *a, const bn_t *b)
{
    // 自高位向低位进行比较，单个uint64_t进行比对
    for (int i = BN_WORDS - 1; i >= 0; i--)
    {
        if (a->limbs[i] > b->limbs[i])
            return 1;
        if (a->limbs[i] < b->limbs[i])
            return 0;
    }
    return 1;
}

// 减法 (MSVC _subborrow_u64)
void bn_sub(const bn_t *a, const bn_t *b, bn_t *res)
{
    /*
    unsigned char _subborrow_u64(
    unsigned char borrow_in,  // 输入的借位（0或1）
    unsigned long long a,     // 被减数
    unsigned long long b,     // 减数
    unsigned long long* out   // 结果
    );
    */
    unsigned char borrow = 0;
    for (int i = 0; i < BN_WORDS; i++)
    {
        borrow = _subborrow_u64(borrow, a->limbs[i], b->limbs[i], &res->limbs[i]);
    }
}

void hex_to_bn(const char *hex, bn_t *bn)
{
    memset(bn, 0, sizeof(bn_t));
    int len = (int)strlen(hex);
    if (len >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
    {
        hex += 2;
        len -= 2;
    }

    int word_idx = 0;
    int shift = 0;
    for (int i = len - 1; i >= 0; i--)
    {
        char c = hex[i];
        uint64_t val = 0;
        if (c >= '0' && c <= '9')
            val = c - '0';
        else if (c >= 'a' && c <= 'f')
            val = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            val = c - 'A' + 10;
        else
            continue;

        bn->limbs[word_idx] |= (val << shift);
        shift += 4;
        if (shift >= 64)
        {
            shift = 0;
            word_idx++;
            if (word_idx >= BN_WORDS)
                break;
        }
    }
}

void bytes_to_bn(const uint8_t *bytes, int len, bn_t *bn)
{
    memset(bn, 0, sizeof(bn_t));
    for (int i = 0; i < len; i++)
    {
        int word_idx = (len - 1 - i) / 8;
        int byte_pos = (len - 1 - i) % 8;
        bn->limbs[word_idx] |= ((uint64_t)bytes[i] << (byte_pos * 8));
    }
}

void bn_to_bytes(const bn_t *bn, uint8_t *bytes, int len)
{
    memset(bytes, 0, len);
    for (int i = 0; i < len; i++)
    {
        int word_idx = (len - 1 - i) / 8;
        int byte_pos = (len - 1 - i) % 8;
        bytes[i] = (uint8_t)(bn->limbs[word_idx] >> (byte_pos * 8));
    }
}

// 蒙哥马利算法
// 计算 n0'
uint64_t compute_n0(uint64_t n0)
{
    // 初始估值，基于 n0 的 5-bit 逆元查找表或简单近似
    uint64_t x = 1;
    // 迭代计算 x = x * (2 - n0 * x) mod 2 ^ k
    // 对于 64-bit，通常 5~6 次迭代即可收敛
    for (int i = 0; i < 6; i++)
        x = x * (2 - n0 * x);
    // 我们需要的是 -N^{-1}，即 x 的补码
    return ~x + 1;
}

// CIOS 模乘
void mon_pro_cios(const bn_t *A, const bn_t *B, const bn_t *N, uint64_t n0_prime, bn_t *result)
{
    // T 用来存储 A · B
    uint64_t T[BN_WORDS + 2] = {0};

    for (int i = 0; i < BN_WORDS; i++)
    {
        uint64_t a_i = A->limbs[i];
        uint64_t carry = 0;

        // Operand Scanning: T[j] += A[i]*B[j] + carry
        for (int j = 0; j < BN_WORDS; j++)
        {
            uint64_t hi, lo;
            lo = _umul128(a_i, B->limbs[j], &hi);

            // sum = lo + T[j] + carry
            // carry = hi + carry_from_sum

            // T[j] = T[j] + lo
            unsigned char c1 = _addcarry_u64(0, T[j], lo, &T[j]);

            // T[j] = T[j] + carry (上一轮的进位)
            unsigned char c2 = _addcarry_u64(0, T[j], carry, &T[j]);

            // 计算本轮最终进位：high部分 + c1 + c2
            // 原理：(2^64-1)^2 + (2^64-1) + (2^64-1) < 2^128，所以高位sum绝对不会溢出uint64
            carry = hi + c1 + c2;
        }

        // 处理 T[BN_WORDS]
        uint64_t sum_hi;
        unsigned char c_end = _addcarry_u64(0, T[BN_WORDS], carry, &sum_hi);
        T[BN_WORDS] = sum_hi;
        T[BN_WORDS + 1] = c_end; // 这里的 c_end 只能是 0 或 1

        // Reduction Scanning
        uint64_t m = T[0] * n0_prime;

        // j=0 特殊处理: (m * N[0] + T[0]) 结果低64位必为0，只关心进位
        uint64_t mn_hi, mn_lo;
        mn_lo = _umul128(m, N->limbs[0], &mn_hi);
        unsigned char rc = _addcarry_u64(0, T[0], mn_lo, &mn_lo); // 结果丢弃
        carry = mn_hi + rc;

        for (int j = 1; j < BN_WORDS; j++)
        {
            // 目标: T[j-1] = (T[j] + m*N[j] + carry) 的低64位
            mn_lo = _umul128(m, N->limbs[j], &mn_hi);

            // T[j-1] = T[j] + mn_lo
            unsigned char c1 = _addcarry_u64(0, T[j], mn_lo, &T[j - 1]);

            // T[j-1] = T[j-1] + carry
            unsigned char c2 = _addcarry_u64(0, T[j - 1], carry, &T[j - 1]);

            // Update carry
            carry = mn_hi + c1 + c2;
        }

        // 处理最高位更新: T[BN_WORDS-1] = T[BN_WORDS] + carry
        unsigned char end_c1 = _addcarry_u64(0, T[BN_WORDS], carry, &T[BN_WORDS - 1]);

        // T[BN_WORDS] = T[BN_WORDS+1] + end_c1
        _addcarry_u64(0, T[BN_WORDS + 1], end_c1, &T[BN_WORDS]);

        // T[BN_WORDS+1] 归零
        T[BN_WORDS + 1] = 0;
    }

    // 复制结果
    for (int k = 0; k < BN_WORDS; k++)
        result->limbs[k] = T[k];

    // 条件减法
    int need_sub = (T[BN_WORDS] > 0);
    if (!need_sub && bn_ge(result, N))
        need_sub = 1;
    if (need_sub)
        bn_sub(result, N, result);
}

// 模幂运算
// use_ladder: 0 = Square-and-Multiply (Encrypt), 1 = Montgomery Ladder (Decrypt)
void mod_exp(const bn_t *M, const bn_t *E, const bn_t *N, const bn_t *RR, uint64_t n0_prime, bn_t *res, int use_ladder)
{
    bn_t x_bar, A, R1;
    bn_t one = {0};
    one.limbs[0] = 1;

    mon_pro_cios(M, RR, N, n0_prime, &x_bar);
    mon_pro_cios(&one, RR, N, n0_prime, &A);

    // 如果是 Ladder 模式，需要初始化 R1
    if (use_ladder)
    {
        R1 = x_bar; // R1 = M (Mont domain)
        // A = 1 (Mont domain), 相当于 R0
    }

    int bit_len = RSA_BITS;
    // 找到 E 的最高有效位
    for (int i = BN_WORDS - 1; i >= 0; i--)
    {
        if (E->limbs[i] != 0)
        {
            for (int b = 63; b >= 0; b--)
            {
                if ((E->limbs[i] >> b) & 1)
                {
                    bit_len = i * 64 + b + 1;
                    goto found_msb;
                }
            }
        }
    }
    bit_len = 0;
// 找到最高有效位后进行模幂运算
found_msb:

    for (int i = bit_len - 1; i >= 0; i--)
    {
        int word_idx = i / 64;
        int bit_idx = i % 64;
        int bit = (E->limbs[word_idx] >> bit_idx) & 1;

        if (use_ladder)
        {
            // 蒙哥马利阶梯乘法 (Montgomery Ladder)
            // 无论 bit 是 0 还是 1，都执行一次乘法和一次平方(此处为两次乘法)
            if (bit)
            {
                // bit == 1: R0 = R0 * R1; R1 = R1 * R1
                mon_pro_cios(&A, &R1, N, n0_prime, &A);
                mon_pro_cios(&R1, &R1, N, n0_prime, &R1);
            }
            else
            {
                // bit == 0: R1 = R1 * R0; R0 = R0 * R0
                mon_pro_cios(&R1, &A, N, n0_prime, &R1);
                mon_pro_cios(&A, &A, N, n0_prime, &A);
            }
        }
        else
        {
            // 平方-乘 (Square-and-Multiply)
            mon_pro_cios(&A, &A, N, n0_prime, &A);
            if (bit)
            {
                mon_pro_cios(&A, &x_bar, N, n0_prime, &A);
            }
        }
    }

    memset(&one, 0, sizeof(one));
    one.limbs[0] = 1;
    mon_pro_cios(&A, &one, N, n0_prime, res);
}

// PKCS#1 v1.5 IO

void pkcs1_v15_pad(const uint8_t *msg, int msg_len, uint8_t *padded, int key_len)
{
    if (msg_len > key_len - 11)
    {
        printf("Message too long!\n");
        exit(1);
    }
    padded[0] = 0x00;
    padded[1] = 0x02;
    int ps_len = key_len - msg_len - 3;
    for (int i = 0; i < ps_len; i++)
    {
        do
        {
            padded[2 + i] = (uint8_t)(rand() % 255 + 1);
        } while (padded[2 + i] == 0);
    }
    padded[2 + ps_len] = 0x00;
    memcpy(padded + 2 + ps_len + 1, msg, msg_len);
}

int pkcs1_v15_unpad(const uint8_t *padded, int key_len, uint8_t *out_msg)
{
    if (padded[0] != 0x00 || padded[1] != 0x02)
        return -1;
    int idx = 2;
    while (idx < key_len && padded[idx] != 0x00)
        idx++;
    if (idx >= key_len)
        return -1;
    idx++;
    int msg_len = key_len - idx;
    memcpy(out_msg, padded + idx, msg_len);
    return msg_len;
}

int read_file(const char *filename, uint8_t **buffer, size_t *file_size)
{
    FILE *file = fopen(filename, "rb");
    if (!file)
    {
        printf("Error: Cannot open file '%s'\n", filename);
        return 0;
    }
    fseek(file, 0, SEEK_END);
    *file_size = ftell(file);
    fseek(file, 0, SEEK_SET);
    *buffer = (uint8_t *)malloc(*file_size);
    if (!*buffer)
    {
        fclose(file);
        return 0;
    }
    fread(*buffer, 1, *file_size, file);
    fclose(file);
    return 1;
}

int write_file(const char *filename, const uint8_t *buffer, size_t buffer_size)
{
    FILE *file = fopen(filename, "wb");
    if (!file)
        return 0;
    fwrite(buffer, 1, buffer_size, file);
    fclose(file);
    return 1;
}

void get_file_path(const char *prompt, char *buffer, int buffer_size)
{
    printf("%s", prompt);
    fgets(buffer, buffer_size, stdin);
    buffer[strcspn(buffer, "\n")] = 0;
}

int rsa_encrypt_file(const char *input_file, const char *output_file, const bn_t *N, const bn_t *E, const bn_t *RR, uint64_t n0_prime)
{
    uint8_t *input_data = NULL;
    size_t input_size = 0;
    if (!read_file(input_file, &input_data, &input_size))
        return 0;

    size_t num_blocks = (input_size + MAX_PLAINTEXT_SIZE - 1) / MAX_PLAINTEXT_SIZE;
    size_t output_size = num_blocks * KEY_BYTES;
    uint8_t *output_data = (uint8_t *)malloc(output_size);

    setConsoleColor(FOREGROUND_BLUE | FOREGROUND_INTENSITY);
    printf("\n-----------------------------------------Encryption Stage-----------------------------------------\n");
    printf("Input file: %s\n", input_file);
    printf("Encrypting %zu blocks...\n", num_blocks);

    Timer t;
    timer_start(&t);
    for (size_t block = 0; block < num_blocks; block++)
    {
        size_t offset = block * MAX_PLAINTEXT_SIZE;
        size_t block_size = (offset + MAX_PLAINTEXT_SIZE <= input_size) ? MAX_PLAINTEXT_SIZE : input_size - offset;
        uint8_t padded[KEY_BYTES];
        pkcs1_v15_pad(input_data + offset, (int)block_size, padded, KEY_BYTES);
        bn_t M, C;
        bytes_to_bn(padded, KEY_BYTES, &M);
        // Encrypt: use_ladder = 0
        mod_exp(&M, E, N, RR, n0_prime, &C, 0);
        bn_to_bytes(&C, output_data + block * KEY_BYTES, KEY_BYTES);
    }
    double elapsed = timer_stop(&t);
    printf("Total encryption time: %.3f ms\n", elapsed);

    int res = write_file(output_file, output_data, output_size);
    printf("Encryption completed successfully!\n");
    resetConsoleColor();
    free(input_data);
    free(output_data);
    return res;
}

int rsa_decrypt_file(const char *input_file, const char *output_file, const bn_t *N, const bn_t *D, const bn_t *RR, uint64_t n0_prime)
{
    uint8_t *input_data = NULL;
    size_t input_size = 0;
    if (!read_file(input_file, &input_data, &input_size))
        return 0;
    if (input_size % KEY_BYTES != 0)
    {
        printf("Invalid size\n");
        free(input_data);
        return 0;
    }

    size_t num_blocks = input_size / KEY_BYTES;
    uint8_t *output_data = (uint8_t *)malloc(num_blocks * MAX_PLAINTEXT_SIZE);

    setConsoleColor(FOREGROUND_RED | FOREGROUND_GREEN);
    printf("\n-----------------------------------------Decryption Stage-----------------------------------------\n");
    printf("Input file: %s\n", input_file);
    printf("Decrypting %zu blocks...\n", num_blocks);

    Timer t;
    timer_start(&t);
    size_t total_output_size = 0;

    for (size_t block = 0; block < num_blocks; block++)
    {
        bn_t C, M_dec;
        bytes_to_bn(input_data + block * KEY_BYTES, KEY_BYTES, &C);
        // Decrypt: use_ladder = 1
        mod_exp(&C, D, N, RR, n0_prime, &M_dec, 1);

        uint8_t dec_bytes[KEY_BYTES];
        bn_to_bytes(&M_dec, dec_bytes, KEY_BYTES);
        uint8_t plaintext[MAX_PLAINTEXT_SIZE];
        int len = pkcs1_v15_unpad(dec_bytes, KEY_BYTES, plaintext);

        if (len <= 0)
        {
            printf("\n[ERROR] Padding error in block %zu!\n", block);
            // 调试用：打印解密出来的错误数据的头部
            printf("Decrypted Header: %02X %02X\n", dec_bytes[0], dec_bytes[1]);
            free(input_data);
            free(output_data);
            return 0;
        }
        memcpy(output_data + total_output_size, plaintext, len);
        total_output_size += len;
    }
    double elapsed = timer_stop(&t);
    printf("Total decryption time: %.3f ms\n", elapsed);

    int res = write_file(output_file, output_data, total_output_size);
    printf("Decryption completed successfully!\n");
    resetConsoleColor();
    free(input_data);
    free(output_data);
    return res;
}

// 速度测试函数
void rsa_speed_test(const bn_t *N, const bn_t *E, const bn_t *D, const bn_t *RR, uint64_t n0_prime)
{
    printf("\nStarting strict 10s Speed Test...\n");

    bn_t sample_msg, res;
    memset(&sample_msg, 0x55, sizeof(bn_t));
    sample_msg.limbs[BN_WORDS - 1] = 0;

    // 测定10s内加密次数
    setConsoleColor(FOREGROUND_BLUE | FOREGROUND_INTENSITY);
    printf("\n[Testing Encrypt Speed (e=0x10001)]...\n");
    Timer t1;
    timer_start(&t1);
    long long count_enc = 0;
    while (1)
    {
        mod_exp(&sample_msg, E, N, RR, n0_prime, &res, 0); // use_ladder = 0
        count_enc++;
        if (count_enc % 1000 == 0)
        {
            if (timer_stop(&t1) >= 10000.0)
                break;
        }
    }
    double time1 = timer_stop(&t1) / 1000.0;
    printf("Encrypt: %lld ops in %.2f s (%.1f ops/sec)\n", count_enc, time1, count_enc / time1);

    // 测定10s内解密次数
    setConsoleColor(FOREGROUND_RED | FOREGROUND_GREEN);
    printf("\n[Testing Decrypt Speed (d=...)]...\n");
    Timer t2;
    timer_start(&t2);
    long long count_dec = 0;
    while (1)
    {
        mod_exp(&sample_msg, D, N, RR, n0_prime, &res, 1); // use_ladder = 1
        count_dec++;
        if (count_dec % 10 == 0)
        {
            if (timer_stop(&t2) >= 10000.0)
                break;
        }
    }
    double time2 = timer_stop(&t2) / 1000.0;
    printf("Decrypt: %lld ops in %.2f s (%.1f ops/sec)\n", count_dec, time2, count_dec / time2);
    resetConsoleColor();
}

int main()
{
    system("chcp 65001"); // 避免编码问题
    system("cls");
    srand((unsigned)time(NULL));
    print_mask();

    const char *N_str = "0xb1f2496feba45b49993225f7e827304cec4dd5538fa460b82f656ff04fdab60902105bbafa7f097cd6f5a3c442cca91d90630024c9303676acae8ce57818dcae99e0779ba305f1065cf77e28fdd1e2ca1a6757aa60f4f04a6a9309a1c11908fb9983047d6dc5b76616b4236ce748a7e6c17152f3f491c2405e9e96ccfa8eb8a8f3341ce53b6f35de710fcb2e3d685f1823d754b4910016e8e3ea9249242cb119bdd410486518a4f8cbf4dcb18088b4b83f8c10565d00b932ff087d502a5b045dfa40d5645d5197a7e8895734f98feb34b29c7dd14116c15659ad35b2944f45fbcd31755edf55fa590e4fa596865fb481d747e78b970d60efcd7b0ce824056027";
    const char *E_str = "0x10001";
    const char *D_str = "0x23eaaf7ff3a41cf8e1ff0942dc8cec66da5b6b6f8e52b362f9ce13a601b8377de1f8c34b1e3c7e01c0b19bf8853321ff61a159ea12e1b45c87c643921d87872386d393d0ca3aecc748047c6671b4e77dbb8e98573f72b0fd943d517860ad58eecfb16e3a92e99176fda6267058ce8575421e498c0c154f8c068d240b0397c315a093a848225d3afd0a507e09b0563274135466aa42668134f0569f677790f2717d9be4eac0b5b2b48c5f9dfac1df7be00e1351798bcdfa867c81d7016ec3390814fc67a8123027dd0d577ee2d4220e2b0fa15ac755cbbfa9cb355e34ab9fc661e8354303135bd2afeb72722bcbdbbe20d67eeb4d689ebf03748f394847863b61";

    bn_t N, E, D;
    hex_to_bn(N_str, &N);
    hex_to_bn(E_str, &E);
    hex_to_bn(D_str, &D);

    setConsoleColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    printf("Pre-computing R^2 mod N and N0'...\n");

    bn_t RR;
    memset(&RR, 0, sizeof(RR));
    RR.limbs[0] = 1;
    // 移位计算 R^2 mod N
    for (int i = 0; i < 4096; i++)
    {
        unsigned char carry = 0;
        for (int j = 0; j < BN_WORDS; j++)
        {
            unsigned char next_carry = (unsigned char)(RR.limbs[j] >> 63);
            RR.limbs[j] = (RR.limbs[j] << 1) | carry;
            carry = next_carry;
        }
        if (carry || bn_ge(&RR, &N))
        {
            bn_sub(&RR, &N, &RR);
        }
    }
    uint64_t n0_prime = compute_n0(N.limbs[0]);
    printf("Pre-computation completed.\n");

    printf("\nSelect operation mode:\n");
    printf("[E]ncrypt file\n");
    printf("[D]ecrypt file\n");
    printf("[S]peed test (10s benchmark)\n");
    printf("Your choice:>>> ");

    char choice_str[10];
    fgets(choice_str, sizeof(choice_str), stdin);
    // 转换为大写字母
    char choice = toupper(choice_str[0]);

    char input_file[256];
    char output_file[256];

    switch (choice)
    {
    case 'E':
        get_file_path("\nEnter input file to encrypt:>>> ", input_file, sizeof(input_file));
        get_file_path("Enter output encrypted file (.bin): ", output_file, sizeof(output_file));
        rsa_encrypt_file(input_file, output_file, &N, &E, &RR, n0_prime);
        break;
    case 'D':
        get_file_path("\nEnter input file to decrypt (.bin): ", input_file, sizeof(input_file));
        get_file_path("Enter output decrypted file: ", output_file, sizeof(output_file));
        rsa_decrypt_file(input_file, output_file, &N, &D, &RR, n0_prime);
        break;
    case 'S':
        rsa_speed_test(&N, &E, &D, &RR, n0_prime);
        break;
    default:
        printf("Invalid choice!\n");
        break;
    }

    resetConsoleColor();
    printf("\nPress Enter to exit...");
    getchar();
    return 0;
}