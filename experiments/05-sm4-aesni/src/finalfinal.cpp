/*
 * File Name: final.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 -maes -msse4.1 final.cpp -o final.exe
 */

#include <immintrin.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <cstring>
#include <string>
#include <iomanip>
#include <chrono>

using namespace std;

class SM4_AESNI_OPT
{
private:
    __m128i rk[32]; // Round Keys

    // Constants
    const __m128i C0F = _mm_set1_epi8(0x0F);
    const __m128i SHR = _mm_set_epi64x(0x0306090C0F020508, 0x0B0E0104070A0D00);
    const __m128i M1L = _mm_set_epi64x(0xC7C1B4B222245157, 0x9197E2E474720701);
    const __m128i M1H = _mm_set_epi64x(0xF052B91BF95BB012, 0xE240AB09EB49A200);
    const __m128i M2L = _mm_set_epi64x(0xEDD14478172BBE82, 0x5B67F2CEA19D0834);
    const __m128i M2H = _mm_set_epi64x(0x11CDBE62CC1063BF, 0xAE7201DD73AFDC00);

    const __m128i R08 = _mm_set_epi64x(0x0E0D0C0F0A09080B, 0x0605040702010003);
    const __m128i R16 = _mm_set_epi64x(0x0D0C0F0E09080B0A, 0x0504070601000302);
    const __m128i R24 = _mm_set_epi64x(0x0C0F0E0D080B0A09, 0x0407060500030201);

    const __m128i FLP = _mm_set_epi64x(0x0C0D0E0F08090A0B, 0x0405060700010203);

    // Helper: Pure S-Box Logic (Used for Key Schedule & Encryption)
    inline __m128i sm4_sbox_core(__m128i x) {
        // Affine 1 (SM4 -> AES)
        __m128i y = _mm_and_si128(x, C0F);
        y = _mm_shuffle_epi8(M1L, y);
        x = _mm_srli_epi64(x, 4);
        x = _mm_and_si128(x, C0F);
        x = _mm_xor_si128(_mm_shuffle_epi8(M1H, x), y);

        // Inverse ShiftRows
        x = _mm_shuffle_epi8(x, SHR);

        // AES Instruction (SubBytes)
        x = _mm_aesenclast_si128(x, C0F);

        // Affine 2 (AES -> SM4)
        y = _mm_andnot_si128(x, C0F);
        y = _mm_shuffle_epi8(M2L, y);
        x = _mm_srli_epi64(x, 4);
        x = _mm_and_si128(x, C0F);
        x = _mm_xor_si128(_mm_shuffle_epi8(M2H, x), y);

        return x; // Returns result of S-Box
    }

    // Helper: Linear Transforms

    // L(B) for Encryption: B ^ (B<<<2) ^ (B<<<10) ^ (B<<<18) ^ (B<<<24)
    inline __m128i sm4_linear_enc(__m128i x) {
        __m128i y = _mm_xor_si128(x, _mm_shuffle_epi8(x, R08));
        y = _mm_xor_si128(y, _mm_shuffle_epi8(x, R16));
        __m128i y_rot2 = _mm_xor_si128(_mm_slli_epi32(y, 2), _mm_srli_epi32(y, 30));
        return _mm_xor_si128(x, _mm_xor_si128(y_rot2, _mm_shuffle_epi8(x, R24)));
    }

    // Optimized Key Schedule
    void sm4_set_key_optimized(const uint8_t key[16]) {
        uint32_t MK[4], k[36];
        auto GET_UINT32_BE = [](const uint8_t* b, int i) {
            return (uint32_t(b[i * 4]) << 24) | (uint32_t(b[i * 4 + 1]) << 16) |
                (uint32_t(b[i * 4 + 2]) << 8) | uint32_t(b[i * 4 + 3]);
            };

        const uint32_t FK[4] = { 0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc };
        const uint32_t CK[32] = {
            0x00070e15,0x1c232a31,0x383f464d,0x545b6269,0x70777e85,0x8c939aa1,0xa8afb6bd,0xc4cbd2d9,
            0xe0e7eef5,0xfc030a11,0x181f262d,0x343b4249,0x50575e65,0x6c737a81,0x888f969d,0xa4abb2b9,
            0xc0c7ced5,0xdce3eaf1,0xf8ff060d,0x141b2229,0x30373e45,0x4c535a61,0x686f767d,0x848b9299,
            0xa0a7aeb5,0xbcc3cad1,0xd8dfe6ed,0xf4fb0209,0x10171e25,0x2c333a41,0x484f565d,0x646b7279
        };

        for (int i = 0; i < 4; i++) MK[i] = GET_UINT32_BE(key, i);
        for (int i = 0; i < 4; i++) k[i] = MK[i] ^ FK[i];

        for (int i = 0; i < 32; i++) {
            uint32_t x = k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i];

            __m128i v_x = _mm_set1_epi32(x);
            v_x = sm4_sbox_core(v_x);
            uint32_t B = _mm_cvtsi128_si32(v_x);

            // Key Schedule Linear Transform: L'(B) = B ^ (B<<<13) ^ (B<<<23)
#define ROL(val, n) ((val << n) | (val >> (32 - n)))
            k[i + 4] = k[i] ^ (B ^ ROL(B, 13) ^ ROL(B, 23));

            rk[i] = _mm_set1_epi32(k[i + 4]);
        }
    }

public:
    SM4_AESNI_OPT(const uint8_t* key) {
        sm4_set_key_optimized(key);
    }

    // Encrypt 8 Blocks in Parallel (Interleaved 2x4)
    void Encrypt8Blocks(uint8_t* out, const uint8_t* in) {
        // Load 8 Blocks
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in)), FLP);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 16)), FLP);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 32)), FLP);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 48)), FLP);

        __m128i n0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 64)), FLP);
        __m128i n1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 80)), FLP);
        __m128i n2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 96)), FLP);
        __m128i n3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 112)), FLP);

        // Transpose Batch 1
        __m128i T0 = _mm_unpacklo_epi32(m0, m1); __m128i T1 = _mm_unpacklo_epi32(m2, m3);
        __m128i T2 = _mm_unpackhi_epi32(m0, m1); __m128i T3 = _mm_unpackhi_epi32(m2, m3);
        __m128i X0 = _mm_unpacklo_epi64(T0, T1); __m128i X1 = _mm_unpackhi_epi64(T0, T1);
        __m128i X2 = _mm_unpacklo_epi64(T2, T3); __m128i X3 = _mm_unpackhi_epi64(T2, T3);

        // Transpose Batch 2
        __m128i U0 = _mm_unpacklo_epi32(n0, n1); __m128i U1 = _mm_unpacklo_epi32(n2, n3);
        __m128i U2 = _mm_unpackhi_epi32(n0, n1); __m128i U3 = _mm_unpackhi_epi32(n2, n3);
        __m128i Y0 = _mm_unpacklo_epi64(U0, U1); __m128i Y1 = _mm_unpackhi_epi64(U0, U1);
        __m128i Y2 = _mm_unpacklo_epi64(U2, U3); __m128i Y3 = _mm_unpackhi_epi64(U2, U3);

        __m128i tmp_x, tmp_y;

        // Unrolled Loop (Step 4)
        for (int i = 0; i < 32; i += 4) {
            // Round i
            tmp_x = _mm_xor_si128(X1, X2); tmp_x = _mm_xor_si128(tmp_x, X3); tmp_x = _mm_xor_si128(tmp_x, rk[i]);
            tmp_y = _mm_xor_si128(Y1, Y2); tmp_y = _mm_xor_si128(tmp_y, Y3); tmp_y = _mm_xor_si128(tmp_y, rk[i]);

            tmp_x = sm4_sbox_core(tmp_x); // S-Box
            tmp_y = sm4_sbox_core(tmp_y); // ILP: Execute S-Box for Batch 2 while Batch 1 finishes

            tmp_x = sm4_linear_enc(tmp_x); // Linear
            tmp_y = sm4_linear_enc(tmp_y);

            X0 = _mm_xor_si128(X0, tmp_x);
            Y0 = _mm_xor_si128(Y0, tmp_y);

            // Round i+1
            tmp_x = _mm_xor_si128(X2, X3); tmp_x = _mm_xor_si128(tmp_x, X0); tmp_x = _mm_xor_si128(tmp_x, rk[i + 1]);
            tmp_y = _mm_xor_si128(Y2, Y3); tmp_y = _mm_xor_si128(tmp_y, Y0); tmp_y = _mm_xor_si128(tmp_y, rk[i + 1]);
            tmp_x = sm4_linear_enc(sm4_sbox_core(tmp_x));
            tmp_y = sm4_linear_enc(sm4_sbox_core(tmp_y));
            X1 = _mm_xor_si128(X1, tmp_x);
            Y1 = _mm_xor_si128(Y1, tmp_y);

            // Round i+2
            tmp_x = _mm_xor_si128(X3, X0); tmp_x = _mm_xor_si128(tmp_x, X1); tmp_x = _mm_xor_si128(tmp_x, rk[i + 2]);
            tmp_y = _mm_xor_si128(Y3, Y0); tmp_y = _mm_xor_si128(tmp_y, Y1); tmp_y = _mm_xor_si128(tmp_y, rk[i + 2]);
            tmp_x = sm4_linear_enc(sm4_sbox_core(tmp_x));
            tmp_y = sm4_linear_enc(sm4_sbox_core(tmp_y));
            X2 = _mm_xor_si128(X2, tmp_x);
            Y2 = _mm_xor_si128(Y2, tmp_y);

            // Round i+3
            tmp_x = _mm_xor_si128(X0, X1); tmp_x = _mm_xor_si128(tmp_x, X2); tmp_x = _mm_xor_si128(tmp_x, rk[i + 3]);
            tmp_y = _mm_xor_si128(Y0, Y1); tmp_y = _mm_xor_si128(tmp_y, Y2); tmp_y = _mm_xor_si128(tmp_y, rk[i + 3]);
            tmp_x = sm4_linear_enc(sm4_sbox_core(tmp_x));
            tmp_y = sm4_linear_enc(sm4_sbox_core(tmp_y));
            X3 = _mm_xor_si128(X3, tmp_x);
            Y3 = _mm_xor_si128(Y3, tmp_y);
        }

        // Reverse Transpose Batch 1 (Result: X3, X2, X1, X0)
        T0 = _mm_unpacklo_epi32(X3, X2); T1 = _mm_unpacklo_epi32(X1, X0);
        T2 = _mm_unpackhi_epi32(X3, X2); T3 = _mm_unpackhi_epi32(X1, X0);
        m0 = _mm_unpacklo_epi64(T0, T1); m1 = _mm_unpackhi_epi64(T0, T1);
        m2 = _mm_unpacklo_epi64(T2, T3); m3 = _mm_unpackhi_epi64(T2, T3);

        // Reverse Transpose Batch 2
        U0 = _mm_unpacklo_epi32(Y3, Y2); U1 = _mm_unpacklo_epi32(Y1, Y0);
        U2 = _mm_unpackhi_epi32(Y3, Y2); U3 = _mm_unpackhi_epi32(Y1, Y0);
        n0 = _mm_unpacklo_epi64(U0, U1); n1 = _mm_unpackhi_epi64(U0, U1);
        n2 = _mm_unpacklo_epi64(U2, U3); n3 = _mm_unpackhi_epi64(U2, U3);

        // Store
        _mm_storeu_si128((__m128i*)(out), _mm_shuffle_epi8(m0, FLP));
        _mm_storeu_si128((__m128i*)(out + 16), _mm_shuffle_epi8(m1, FLP));
        _mm_storeu_si128((__m128i*)(out + 32), _mm_shuffle_epi8(m2, FLP));
        _mm_storeu_si128((__m128i*)(out + 48), _mm_shuffle_epi8(m3, FLP));
        _mm_storeu_si128((__m128i*)(out + 64), _mm_shuffle_epi8(n0, FLP));
        _mm_storeu_si128((__m128i*)(out + 80), _mm_shuffle_epi8(n1, FLP));
        _mm_storeu_si128((__m128i*)(out + 96), _mm_shuffle_epi8(n2, FLP));
        _mm_storeu_si128((__m128i*)(out + 112), _mm_shuffle_epi8(n3, FLP));
    }

    // Encrypt 4 Blocks (Fallback for tail)
    void Encrypt4Blocks(uint8_t* out, const uint8_t* in) {

        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in)), FLP);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 16)), FLP);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 32)), FLP);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(in + 48)), FLP);
        __m128i T0 = _mm_unpacklo_epi32(m0, m1); __m128i T1 = _mm_unpacklo_epi32(m2, m3);
        __m128i T2 = _mm_unpackhi_epi32(m0, m1); __m128i T3 = _mm_unpackhi_epi32(m2, m3);
        __m128i X0 = _mm_unpacklo_epi64(T0, T1); __m128i X1 = _mm_unpackhi_epi64(T0, T1);
        __m128i X2 = _mm_unpacklo_epi64(T2, T3); __m128i X3 = _mm_unpackhi_epi64(T2, T3);

        for (int i = 0; i < 32; i += 4) {
            X0 = _mm_xor_si128(X0, sm4_linear_enc(sm4_sbox_core(_mm_xor_si128(_mm_xor_si128(X1, X2), _mm_xor_si128(X3, rk[i])))));
            X1 = _mm_xor_si128(X1, sm4_linear_enc(sm4_sbox_core(_mm_xor_si128(_mm_xor_si128(X2, X3), _mm_xor_si128(X0, rk[i + 1])))));
            X2 = _mm_xor_si128(X2, sm4_linear_enc(sm4_sbox_core(_mm_xor_si128(_mm_xor_si128(X3, X0), _mm_xor_si128(X1, rk[i + 2])))));
            X3 = _mm_xor_si128(X3, sm4_linear_enc(sm4_sbox_core(_mm_xor_si128(_mm_xor_si128(X0, X1), _mm_xor_si128(X2, rk[i + 3])))));
        }
        T0 = _mm_unpacklo_epi32(X3, X2); T1 = _mm_unpacklo_epi32(X1, X0);
        T2 = _mm_unpackhi_epi32(X3, X2); T3 = _mm_unpackhi_epi32(X1, X0);
        m0 = _mm_unpacklo_epi64(T0, T1); m1 = _mm_unpackhi_epi64(T0, T1);
        m2 = _mm_unpacklo_epi64(T2, T3); m3 = _mm_unpackhi_epi64(T2, T3);
        _mm_storeu_si128((__m128i*)(out), _mm_shuffle_epi8(m0, FLP));
        _mm_storeu_si128((__m128i*)(out + 16), _mm_shuffle_epi8(m1, FLP));
        _mm_storeu_si128((__m128i*)(out + 32), _mm_shuffle_epi8(m2, FLP));
        _mm_storeu_si128((__m128i*)(out + 48), _mm_shuffle_epi8(m3, FLP));
    }

    // PKCS#7 Padding
    vector<uint8_t> Encrypt_ECB_PKCS7(const vector<uint8_t>& plaintext) {
        vector<uint8_t> padded = plaintext;
        uint8_t pad_len = 16 - (padded.size() % 16);
        for (int i = 0; i < pad_len; i++) padded.push_back(pad_len);

        vector<uint8_t> ciphertext(padded.size());
        size_t num_blocks = padded.size() / 16;
        size_t i = 0;

        // Process 8 Blocks at a time (128 Bytes)
        for (; i + 8 <= num_blocks; i += 8) {
            Encrypt8Blocks(ciphertext.data() + i * 16, padded.data() + i * 16);
        }

        while (i + 4 <= num_blocks) {
            Encrypt4Blocks(ciphertext.data() + i * 16, padded.data() + i * 16);
            i += 4;
        }

        if (i < num_blocks) {
            uint8_t temp_in[64] = { 0 };
            uint8_t temp_out[64] = { 0 };
            size_t rem_blocks = num_blocks - i;
            memcpy(temp_in, padded.data() + i * 16, rem_blocks * 16);
            Encrypt4Blocks(temp_out, temp_in);
            memcpy(ciphertext.data() + i * 16, temp_out, rem_blocks * 16);
        }
        return ciphertext;
    }
};

vector<uint8_t> hex_to_bytes(const string& hex) {
    vector<uint8_t> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2) {
        string byteString = hex.substr(i, 2);
        bytes.push_back((uint8_t)strtol(byteString.c_str(), NULL, 16));
    }
    return bytes;
}

int main() {
    try {
        string filename;
        cout << "Enter filename to encrypt >>> ";
        cin >> filename;

        ifstream file(filename, ios::binary);
        if (!file) throw runtime_error("Cannot open file: " + filename);

        file.seekg(0, ios::end);
        vector<uint8_t> data(file.tellg());
        file.seekg(0, ios::beg);
        file.read((char*)data.data(), data.size());
        file.close();

        string key_hex = "a51d2a772b993cd67f7eb019a376f299";
        vector<uint8_t> key = hex_to_bytes(key_hex);

        SM4_AESNI_OPT sm4(key.data());

        cout << "Encrypting " << data.size() << " bytes..." << endl;
        auto start = chrono::high_resolution_clock::now();

        vector<uint8_t> enc = sm4.Encrypt_ECB_PKCS7(data);

        auto end = chrono::high_resolution_clock::now();
        auto duration = chrono::duration_cast<chrono::microseconds>(end - start).count();

        string outname = filename + ".enc.opt";
        ofstream outfile(outname, ios::binary);
        outfile.write((char*)enc.data(), enc.size());
        outfile.close();

        cout << "Done! Saved to: " << outname << endl;
        cout << "Time: " << duration << " us" << endl;
        if (duration > 0) {
            double speed = (data.size() / (1024.0 * 1024.0)) / (duration / 1000000.0);
            cout << "Throughput: " << fixed << setprecision(2) << speed << " MB/s" << endl;
        }

    }
    catch (const exception& e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}