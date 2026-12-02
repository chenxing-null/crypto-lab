#ifndef SBOX_H
#define SBOX_H

#include "common.h"
#include "aes_bit_sliced.h"

class SBox
{
public:
    static inline u8 xnor(u8 a, u8 b)
    {
        return ~(a ^ b) & 0x1;
    }

    // 113 gates
    static inline u8 boolean_sbox(u8 x)
    {
        u8 U0 = (x >> 7) & 1;
        u8 U1 = (x >> 6) & 1;
        u8 U2 = (x >> 5) & 1;
        u8 U3 = (x >> 4) & 1;
        u8 U4 = (x >> 3) & 1;
        u8 U5 = (x >> 2) & 1;
        u8 U6 = (x >> 1) & 1;
        u8 U7 = (x >> 0) & 1;
        // 线性层
        u8 y14 = U3 ^ U5;
        u8 y13 = U0 ^ U6;
        u8 y9 = U0 ^ U3;
        u8 y8 = U0 ^ U5;
        u8 t0 = U1 ^ U2;
        u8 y1 = t0 ^ U7;
        u8 y4 = y1 ^ U3;
        u8 y12 = y13 ^ y14;
        u8 y2 = y1 ^ U0;
        u8 y5 = y1 ^ U6;
        u8 y3 = y5 ^ y8;
        u8 t1 = U4 ^ y12;
        u8 y15 = t1 ^ U5;
        u8 y20 = t1 ^ U1;
        u8 y6 = y15 ^ U7;
        u8 y10 = y15 ^ t0;
        u8 y11 = y20 ^ y9;
        u8 y7 = U7 ^ y11;
        u8 y17 = y10 ^ y11;
        u8 y19 = y10 ^ y8;
        u8 y16 = t0 ^ y11;
        u8 y21 = y13 ^ y16;
        u8 y18 = U0 ^ y16;

        // 乘法层
        u8 t2 = y12 & y15;
        u8 t3 = y3 & y6;
        u8 t4 = t3 ^ t2;
        u8 t5 = y4 & U7;
        u8 t6 = t5 ^ t2;
        u8 t7 = y13 & y16;
        u8 t8 = y5 & y1;
        u8 t9 = t8 ^ t7;
        u8 t10 = y2 & y7;
        u8 t11 = t10 ^ t7;
        u8 t12 = y9 & y11;
        u8 t13 = y14 & y17;
        u8 t14 = t13 ^ t12;
        u8 t15 = y8 & y10;
        u8 t16 = t15 ^ t12;
        u8 t17 = t4 ^ y20;
        u8 t18 = t6 ^ t16;
        u8 t19 = t9 ^ t14;
        u8 t20 = t11 ^ t16;
        u8 t21 = t17 ^ t14;
        u8 t22 = t18 ^ y19;
        u8 t23 = t19 ^ y21;
        u8 t24 = t20 ^ y18;
        u8 t25 = t21 ^ t22;
        u8 t26 = t21 & t23;
        u8 t27 = t24 ^ t26;
        u8 t28 = t25 & t27;
        u8 t29 = t28 ^ t22;
        u8 t30 = t23 ^ t24;
        u8 t31 = t22 ^ t26;
        u8 t32 = t31 & t30;
        u8 t33 = t32 ^ t24;
        u8 t34 = t23 ^ t33;
        u8 t35 = t27 ^ t33;
        u8 t36 = t24 & t35;
        u8 t37 = t36 ^ t34;
        u8 t38 = t27 ^ t36;
        u8 t39 = t29 & t38;
        u8 t40 = t25 ^ t39;
        u8 t41 = t40 ^ t37;
        u8 t42 = t29 ^ t33;
        u8 t43 = t29 ^ t40;
        u8 t44 = t33 ^ t37;
        u8 t45 = t42 ^ t41;

        // 输出层
        u8 z0 = t44 & y15;
        u8 z1 = t37 & y6;
        u8 z2 = t33 & U7;
        u8 z3 = t43 & y16;
        u8 z4 = t40 & y1;
        u8 z5 = t29 & y7;
        u8 z6 = t42 & y11;
        u8 z7 = t45 & y17;
        u8 z8 = t41 & y10;
        u8 z9 = t44 & y12;
        u8 z10 = t37 & y3;
        u8 z11 = t33 & y4;
        u8 z12 = t43 & y13;
        u8 z13 = t40 & y5;
        u8 z14 = t29 & y2;
        u8 z15 = t42 & y9;
        u8 z16 = t45 & y14;
        u8 z17 = t41 & y8;

        u8 tc1 = z15 ^ z16;
        u8 tc2 = z10 ^ tc1;
        u8 tc3 = z9 ^ tc2;
        u8 tc4 = z0 ^ z2;
        u8 tc5 = z1 ^ z0;
        u8 tc6 = z3 ^ z4;
        u8 tc7 = z12 ^ tc4;
        u8 tc8 = z7 ^ tc6;
        u8 tc9 = z8 ^ tc7;
        u8 tc10 = tc8 ^ tc9;
        u8 tc11 = tc6 ^ tc5;
        u8 tc12 = z3 ^ z5;
        u8 tc13 = z13 ^ tc1;
        u8 tc14 = tc4 ^ tc12;

        u8 S3 = tc3 ^ tc11;
        u8 tc18 = tc13 ^ tc14;
        u8 S7 = xnor(z12, tc18);
        u8 tc16 = z6 ^ tc8;
        u8 tc17 = z14 ^ tc10;
        u8 S0 = tc3 ^ tc16;
        u8 S6 = xnor(tc10, tc18);
        u8 S4 = tc14 ^ S3;
        u8 S1 = xnor(S3, tc16);
        u8 tc20 = z15 ^ tc16;
        u8 tc26 = tc17 ^ tc20;
        u8 S2 = xnor(tc26, z17);
        u8 tc21 = tc2 ^ z11;
        u8 S5 = tc21 ^ tc17;

        u8 out = (S0 << 7) | (S1 << 6) | (S2 << 5) | (S3 << 4) | (S4 << 3) | (S5 << 2) | (S6 << 1) | S7;

        return out;
    }

    static inline u8 lookup(u8 x)
    {
        return boolean_sbox(x);
    }

    // 在切片域上直接操作
    static bool apply_bit_sliced_direct(std::array<slice_reg, 128>& state, int num_blocks)
    {
        // 直接在整个128位状态上应用S-box变换
        // 每个字节位置并行处理
        std::array<slice_reg, 128> new_state;

        for (int byte_pos = 0; byte_pos < 16; ++byte_pos)
        {
            // 为当前字节位置提取输入比特
            std::array<slice_reg, 8> input_bits;
            for (int bit = 0; bit < 8; ++bit)
            {
                input_bits[bit] = state[byte_pos * 8 + bit];
            }

            // 应用S-box变换
            std::array<slice_reg, 8> output_bits;
            boolean_sbox_bit_sliced(input_bits, output_bits, num_blocks);

            // 存储结果
            for (int bit = 0; bit < 8; ++bit)
            {
                new_state[byte_pos * 8 + bit] = output_bits[bit];
            }
        }

        // 更新状态
        state = new_state;
        return true;
    }

private:
    // 比特切片版本的布尔表达式S-box
    static void boolean_sbox_bit_sliced(const std::array<slice_reg, 8>& input,
        std::array<slice_reg, 8>& output,
        int num_blocks)
    {
        // 输入: input[0] = MSB(bit7), input[7] = LSB(bit0)
        const slice_reg& U0 = input[0]; // MSB
        const slice_reg& U1 = input[1];
        const slice_reg& U2 = input[2];
        const slice_reg& U3 = input[3];
        const slice_reg& U4 = input[4];
        const slice_reg& U5 = input[5];
        const slice_reg& U6 = input[6];
        const slice_reg& U7 = input[7]; // LSB

        // 线性层
        slice_reg y14 = U3 ^ U5;
        slice_reg y13 = U0 ^ U6;
        slice_reg y9 = U0 ^ U3;
        slice_reg y8 = U0 ^ U5;
        slice_reg t0 = U1 ^ U2;
        slice_reg y1 = t0 ^ U7;
        slice_reg y4 = y1 ^ U3;
        slice_reg y12 = y13 ^ y14;
        slice_reg y2 = y1 ^ U0;
        slice_reg y5 = y1 ^ U6;
        slice_reg y3 = y5 ^ y8;
        slice_reg t1 = U4 ^ y12;
        slice_reg y15 = t1 ^ U5;
        slice_reg y20 = t1 ^ U1;
        slice_reg y6 = y15 ^ U7;
        slice_reg y10 = y15 ^ t0;
        slice_reg y11 = y20 ^ y9;
        slice_reg y7 = U7 ^ y11;
        slice_reg y17 = y10 ^ y11;
        slice_reg y19 = y10 ^ y8;
        slice_reg y16 = t0 ^ y11;
        slice_reg y21 = y13 ^ y16;
        slice_reg y18 = U0 ^ y16;

        // 乘法层
        slice_reg t2 = y12 & y15;
        slice_reg t3 = y3 & y6;
        slice_reg t4 = t3 ^ t2;
        slice_reg t5 = y4 & U7;
        slice_reg t6 = t5 ^ t2;
        slice_reg t7 = y13 & y16;
        slice_reg t8 = y5 & y1;
        slice_reg t9 = t8 ^ t7;
        slice_reg t10 = y2 & y7;
        slice_reg t11 = t10 ^ t7;
        slice_reg t12 = y9 & y11;
        slice_reg t13 = y14 & y17;
        slice_reg t14 = t13 ^ t12;
        slice_reg t15 = y8 & y10;
        slice_reg t16 = t15 ^ t12;
        slice_reg t17 = t4 ^ y20;
        slice_reg t18 = t6 ^ t16;
        slice_reg t19 = t9 ^ t14;
        slice_reg t20 = t11 ^ t16;
        slice_reg t21 = t17 ^ t14;
        slice_reg t22 = t18 ^ y19;
        slice_reg t23 = t19 ^ y21;
        slice_reg t24 = t20 ^ y18;
        slice_reg t25 = t21 ^ t22;
        slice_reg t26 = t21 & t23;
        slice_reg t27 = t24 ^ t26;
        slice_reg t28 = t25 & t27;
        slice_reg t29 = t28 ^ t22;
        slice_reg t30 = t23 ^ t24;
        slice_reg t31 = t22 ^ t26;
        slice_reg t32 = t31 & t30;
        slice_reg t33 = t32 ^ t24;
        slice_reg t34 = t23 ^ t33;
        slice_reg t35 = t27 ^ t33;
        slice_reg t36 = t24 & t35;
        slice_reg t37 = t36 ^ t34;
        slice_reg t38 = t27 ^ t36;
        slice_reg t39 = t29 & t38;
        slice_reg t40 = t25 ^ t39;
        slice_reg t41 = t40 ^ t37;
        slice_reg t42 = t29 ^ t33;
        slice_reg t43 = t29 ^ t40;
        slice_reg t44 = t33 ^ t37;
        slice_reg t45 = t42 ^ t41;

        // 输出层
        slice_reg z0 = t44 & y15;
        slice_reg z1 = t37 & y6;
        slice_reg z2 = t33 & U7;
        slice_reg z3 = t43 & y16;
        slice_reg z4 = t40 & y1;
        slice_reg z5 = t29 & y7;
        slice_reg z6 = t42 & y11;
        slice_reg z7 = t45 & y17;
        slice_reg z8 = t41 & y10;
        slice_reg z9 = t44 & y12;
        slice_reg z10 = t37 & y3;
        slice_reg z11 = t33 & y4;
        slice_reg z12 = t43 & y13;
        slice_reg z13 = t40 & y5;
        slice_reg z14 = t29 & y2;
        slice_reg z15 = t42 & y9;
        slice_reg z16 = t45 & y14;
        slice_reg z17 = t41 & y8;

        slice_reg tc1 = z15 ^ z16;
        slice_reg tc2 = z10 ^ tc1;
        slice_reg tc3 = z9 ^ tc2;
        slice_reg tc4 = z0 ^ z2;
        slice_reg tc5 = z1 ^ z0;
        slice_reg tc6 = z3 ^ z4;
        slice_reg tc7 = z12 ^ tc4;
        slice_reg tc8 = z7 ^ tc6;
        slice_reg tc9 = z8 ^ tc7;
        slice_reg tc10 = tc8 ^ tc9;
        slice_reg tc11 = tc6 ^ tc5;
        slice_reg tc12 = z3 ^ z5;
        slice_reg tc13 = z13 ^ tc1;
        slice_reg tc14 = tc4 ^ tc12;

        slice_reg S3 = tc3 ^ tc11;
        slice_reg tc18 = tc13 ^ tc14;
        slice_reg S7 = ~(z12 ^ tc18);
        slice_reg tc16 = z6 ^ tc8;
        slice_reg tc17 = z14 ^ tc10;
        slice_reg S0 = tc3 ^ tc16;
        slice_reg S6 = ~(tc10 ^ tc18);
        slice_reg S4 = tc14 ^ S3;
        slice_reg S1 = ~(S3 ^ tc16);
        slice_reg tc20 = z15 ^ tc16;
        slice_reg tc26 = tc17 ^ tc20;
        slice_reg S2 = ~(tc26 ^ z17);
        slice_reg tc21 = tc2 ^ z11;
        slice_reg S5 = tc21 ^ tc17;

        // 组合输出字节的各个比特
        output[0] = S0; // MSB
        output[1] = S1;
        output[2] = S2;
        output[3] = S3;
        output[4] = S4;
        output[5] = S5;
        output[6] = S6;
        output[7] = S7; // LSB
    }
};

#endif // SBOX_H