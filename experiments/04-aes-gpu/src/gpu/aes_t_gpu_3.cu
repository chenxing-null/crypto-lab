#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <inttypes.h>
#include <iostream>
#include <fstream>
#include <cstring>
#include <iomanip>
#include <cuda_runtime.h>
#include <device_launch_parameters.h>

// 设置数据块长度16字节（128位）
#define AES_BLOCK_SIZE 16

int calculate_optimal_threads()
{
    cudaDeviceProp prop;
    cudaGetDeviceProperties(&prop, 0);

    int max_threads = prop.maxThreadsPerBlock;
    // 为T表法减少线程数以降低寄存器压力
    int optimal_threads = 1024;

    if (optimal_threads > max_threads)
    {
        optimal_threads = max_threads;
    }

    return optimal_threads;
}

// S盒，host，扩展密钥用
uint8_t s_box[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

// S盒，device，加密用
__constant__ static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

// T表，device，加密用
__device__ __constant__ uint32_t T0[256] = {
    0xc66363a5U, 0xf87c7c84U, 0xee777799U, 0xf67b7b8dU,
    0xfff2f20dU, 0xd66b6bbdU, 0xde6f6fb1U, 0x91c5c554U,
    0x60303050U, 0x02010103U, 0xce6767a9U, 0x562b2b7dU,
    0xe7fefe19U, 0xb5d7d762U, 0x4dababe6U, 0xec76769aU,
    0x8fcaca45U, 0x1f82829dU, 0x89c9c940U, 0xfa7d7d87U,
    0xeffafa15U, 0xb25959ebU, 0x8e4747c9U, 0xfbf0f00bU,
    0x41adadecU, 0xb3d4d467U, 0x5fa2a2fdU, 0x45afafeaU,
    0x239c9cbfU, 0x53a4a4f7U, 0xe4727296U, 0x9bc0c05bU,
    0x75b7b7c2U, 0xe1fdfd1cU, 0x3d9393aeU, 0x4c26266aU,
    0x6c36365aU, 0x7e3f3f41U, 0xf5f7f702U, 0x83cccc4fU,
    0x6834345cU, 0x51a5a5f4U, 0xd1e5e534U, 0xf9f1f108U,
    0xe2717193U, 0xabd8d873U, 0x62313153U, 0x2a15153fU,
    0x0804040cU, 0x95c7c752U, 0x46232365U, 0x9dc3c35eU,
    0x30181828U, 0x379696a1U, 0x0a05050fU, 0x2f9a9ab5U,
    0x0e070709U, 0x24121236U, 0x1b80809bU, 0xdfe2e23dU,
    0xcdebeb26U, 0x4e272769U, 0x7fb2b2cdU, 0xea75759fU,
    0x1209091bU, 0x1d83839eU, 0x582c2c74U, 0x341a1a2eU,
    0x361b1b2dU, 0xdc6e6eb2U, 0xb45a5aeeU, 0x5ba0a0fbU,
    0xa45252f6U, 0x763b3b4dU, 0xb7d6d661U, 0x7db3b3ceU,
    0x5229297bU, 0xdde3e33eU, 0x5e2f2f71U, 0x13848497U,
    0xa65353f5U, 0xb9d1d168U, 0x00000000U, 0xc1eded2cU,
    0x40202060U, 0xe3fcfc1fU, 0x79b1b1c8U, 0xb65b5bedU,
    0xd46a6abeU, 0x8dcbcb46U, 0x67bebed9U, 0x7239394bU,
    0x944a4adeU, 0x984c4cd4U, 0xb05858e8U, 0x85cfcf4aU,
    0xbbd0d06bU, 0xc5efef2aU, 0x4faaaae5U, 0xedfbfb16U,
    0x864343c5U, 0x9a4d4dd7U, 0x66333355U, 0x11858594U,
    0x8a4545cfU, 0xe9f9f910U, 0x04020206U, 0xfe7f7f81U,
    0xa05050f0U, 0x783c3c44U, 0x259f9fbaU, 0x4ba8a8e3U,
    0xa25151f3U, 0x5da3a3feU, 0x804040c0U, 0x058f8f8aU,
    0x3f9292adU, 0x219d9dbcU, 0x70383848U, 0xf1f5f504U,
    0x63bcbcdfU, 0x77b6b6c1U, 0xafdada75U, 0x42212163U,
    0x20101030U, 0xe5ffff1aU, 0xfdf3f30eU, 0xbfd2d26dU,
    0x81cdcd4cU, 0x180c0c14U, 0x26131335U, 0xc3ecec2fU,
    0xbe5f5fe1U, 0x359797a2U, 0x884444ccU, 0x2e171739U,
    0x93c4c457U, 0x55a7a7f2U, 0xfc7e7e82U, 0x7a3d3d47U,
    0xc86464acU, 0xba5d5de7U, 0x3219192bU, 0xe6737395U,
    0xc06060a0U, 0x19818198U, 0x9e4f4fd1U, 0xa3dcdc7fU,
    0x44222266U, 0x542a2a7eU, 0x3b9090abU, 0x0b888883U,
    0x8c4646caU, 0xc7eeee29U, 0x6bb8b8d3U, 0x2814143cU,
    0xa7dede79U, 0xbc5e5ee2U, 0x160b0b1dU, 0xaddbdb76U,
    0xdbe0e03bU, 0x64323256U, 0x743a3a4eU, 0x140a0a1eU,
    0x924949dbU, 0x0c06060aU, 0x4824246cU, 0xb85c5ce4U,
    0x9fc2c25dU, 0xbdd3d36eU, 0x43acacefU, 0xc46262a6U,
    0x399191a8U, 0x319595a4U, 0xd3e4e437U, 0xf279798bU,
    0xd5e7e732U, 0x8bc8c843U, 0x6e373759U, 0xda6d6db7U,
    0x018d8d8cU, 0xb1d5d564U, 0x9c4e4ed2U, 0x49a9a9e0U,
    0xd86c6cb4U, 0xac5656faU, 0xf3f4f407U, 0xcfeaea25U,
    0xca6565afU, 0xf47a7a8eU, 0x47aeaee9U, 0x10080818U,
    0x6fbabad5U, 0xf0787888U, 0x4a25256fU, 0x5c2e2e72U,
    0x381c1c24U, 0x57a6a6f1U, 0x73b4b4c7U, 0x97c6c651U,
    0xcbe8e823U, 0xa1dddd7cU, 0xe874749cU, 0x3e1f1f21U,
    0x964b4bddU, 0x61bdbddcU, 0x0d8b8b86U, 0x0f8a8a85U,
    0xe0707090U, 0x7c3e3e42U, 0x71b5b5c4U, 0xcc6666aaU,
    0x904848d8U, 0x06030305U, 0xf7f6f601U, 0x1c0e0e12U,
    0xc26161a3U, 0x6a35355fU, 0xae5757f9U, 0x69b9b9d0U,
    0x17868691U, 0x99c1c158U, 0x3a1d1d27U, 0x279e9eb9U,
    0xd9e1e138U, 0xebf8f813U, 0x2b9898b3U, 0x22111133U,
    0xd26969bbU, 0xa9d9d970U, 0x078e8e89U, 0x339494a7U,
    0x2d9b9bb6U, 0x3c1e1e22U, 0x15878792U, 0xc9e9e920U,
    0x87cece49U, 0xaa5555ffU, 0x50282878U, 0xa5dfdf7aU,
    0x038c8c8fU, 0x59a1a1f8U, 0x09898980U, 0x1a0d0d17U,
    0x65bfbfdaU, 0xd7e6e631U, 0x844242c6U, 0xd06868b8U,
    0x824141c3U, 0x299999b0U, 0x5a2d2d77U, 0x1e0f0f11U,
    0x7bb0b0cbU, 0xa85454fcU, 0x6dbbbbd6U, 0x2c16163aU};

__device__ __constant__ uint32_t T1[256] = {
    0xa5c66363U, 0x84f87c7cU, 0x99ee7777U, 0x8df67b7bU,
    0x0dfff2f2U, 0xbdd66b6bU, 0xb1de6f6fU, 0x5491c5c5U,
    0x50603030U, 0x03020101U, 0xa9ce6767U, 0x7d562b2bU,
    0x19e7fefeU, 0x62b5d7d7U, 0xe64dababU, 0x9aec7676U,
    0x458fcacaU, 0x9d1f8282U, 0x4089c9c9U, 0x87fa7d7dU,
    0x15effafaU, 0xebb25959U, 0xc98e4747U, 0x0bfbf0f0U,
    0xec41adadU, 0x67b3d4d4U, 0xfd5fa2a2U, 0xea45afafU,
    0xbf239c9cU, 0xf753a4a4U, 0x96e47272U, 0x5b9bc0c0U,
    0xc275b7b7U, 0x1ce1fdfdU, 0xae3d9393U, 0x6a4c2626U,
    0x5a6c3636U, 0x417e3f3fU, 0x02f5f7f7U, 0x4f83ccccU,
    0x5c683434U, 0xf451a5a5U, 0x34d1e5e5U, 0x08f9f1f1U,
    0x93e27171U, 0x73abd8d8U, 0x53623131U, 0x3f2a1515U,
    0x0c080404U, 0x5295c7c7U, 0x65462323U, 0x5e9dc3c3U,
    0x28301818U, 0xa1379696U, 0x0f0a0505U, 0xb52f9a9aU,
    0x090e0707U, 0x36241212U, 0x9b1b8080U, 0x3ddfe2e2U,
    0x26cdebebU, 0x694e2727U, 0xcd7fb2b2U, 0x9fea7575U,
    0x1b120909U, 0x9e1d8383U, 0x74582c2cU, 0x2e341a1aU,
    0x2d361b1bU, 0xb2dc6e6eU, 0xeeb45a5aU, 0xfb5ba0a0U,
    0xf6a45252U, 0x4d763b3bU, 0x61b7d6d6U, 0xce7db3b3U,
    0x7b522929U, 0x3edde3e3U, 0x715e2f2fU, 0x97138484U,
    0xf5a65353U, 0x68b9d1d1U, 0x00000000U, 0x2cc1ededU,
    0x60402020U, 0x1fe3fcfcU, 0xc879b1b1U, 0xedb65b5bU,
    0xbed46a6aU, 0x468dcbcbU, 0xd967bebeU, 0x4b723939U,
    0xde944a4aU, 0xd4984c4cU, 0xe8b05858U, 0x4a85cfcfU,
    0x6bbbd0d0U, 0x2ac5efefU, 0xe54faaaaU, 0x16edfbfbU,
    0xc5864343U, 0xd79a4d4dU, 0x55663333U, 0x94118585U,
    0xcf8a4545U, 0x10e9f9f9U, 0x06040202U, 0x81fe7f7fU,
    0xf0a05050U, 0x44783c3cU, 0xba259f9fU, 0xe34ba8a8U,
    0xf3a25151U, 0xfe5da3a3U, 0xc0804040U, 0x8a058f8fU,
    0xad3f9292U, 0xbc219d9dU, 0x48703838U, 0x04f1f5f5U,
    0xdf63bcbcU, 0xc177b6b6U, 0x75afdadaU, 0x63422121U,
    0x30201010U, 0x1ae5ffffU, 0x0efdf3f3U, 0x6dbfd2d2U,
    0x4c81cdcdU, 0x14180c0cU, 0x35261313U, 0x2fc3ececU,
    0xe1be5f5fU, 0xa2359797U, 0xcc884444U, 0x392e1717U,
    0x5793c4c4U, 0xf255a7a7U, 0x82fc7e7eU, 0x477a3d3dU,
    0xacc86464U, 0xe7ba5d5dU, 0x2b321919U, 0x95e67373U,
    0xa0c06060U, 0x98198181U, 0xd19e4f4fU, 0x7fa3dcdcU,
    0x66442222U, 0x7e542a2aU, 0xab3b9090U, 0x830b8888U,
    0xca8c4646U, 0x29c7eeeeU, 0xd36bb8b8U, 0x3c281414U,
    0x79a7dedeU, 0xe2bc5e5eU, 0x1d160b0bU, 0x76addbdbU,
    0x3bdbe0e0U, 0x56643232U, 0x4e743a3aU, 0x1e140a0aU,
    0xdb924949U, 0x0a0c0606U, 0x6c482424U, 0xe4b85c5cU,
    0x5d9fc2c2U, 0x6ebdd3d3U, 0xef43acacU, 0xa6c46262U,
    0xa8399191U, 0xa4319595U, 0x37d3e4e4U, 0x8bf27979U,
    0x32d5e7e7U, 0x438bc8c8U, 0x596e3737U, 0xb7da6d6dU,
    0x8c018d8dU, 0x64b1d5d5U, 0xd29c4e4eU, 0xe049a9a9U,
    0xb4d86c6cU, 0xfaac5656U, 0x07f3f4f4U, 0x25cfeaeaU,
    0xafca6565U, 0x8ef47a7aU, 0xe947aeaeU, 0x18100808U,
    0xd56fbabaU, 0x88f07878U, 0x6f4a2525U, 0x725c2e2eU,
    0x24381c1cU, 0xf157a6a6U, 0xc773b4b4U, 0x5197c6c6U,
    0x23cbe8e8U, 0x7ca1ddddU, 0x9ce87474U, 0x213e1f1fU,
    0xdd964b4bU, 0xdc61bdbdU, 0x860d8b8bU, 0x850f8a8aU,
    0x90e07070U, 0x427c3e3eU, 0xc471b5b5U, 0xaacc6666U,
    0xd8904848U, 0x05060303U, 0x01f7f6f6U, 0x121c0e0eU,
    0xa3c26161U, 0x5f6a3535U, 0xf9ae5757U, 0xd069b9b9U,
    0x91178686U, 0x5899c1c1U, 0x273a1d1dU, 0xb9279e9eU,
    0x38d9e1e1U, 0x13ebf8f8U, 0xb32b9898U, 0x33221111U,
    0xbbd26969U, 0x70a9d9d9U, 0x89078e8eU, 0xa7339494U,
    0xb62d9b9bU, 0x223c1e1eU, 0x92158787U, 0x20c9e9e9U,
    0x4987ceceU, 0xffaa5555U, 0x78502828U, 0x7aa5dfdfU,
    0x8f038c8cU, 0xf859a1a1U, 0x80098989U, 0x171a0d0dU,
    0xda65bfbfU, 0x31d7e6e6U, 0xc6844242U, 0xb8d06868U,
    0xc3824141U, 0xb0299999U, 0x775a2d2dU, 0x111e0f0fU,
    0xcb7bb0b0U, 0xfca85454U, 0xd66dbbbbU, 0x3a2c1616U};

__device__ __constant__ uint32_t T2[256] = {
    0x63a5c663U, 0x7c84f87cU, 0x7799ee77U, 0x7b8df67bU,
    0xf20dfff2U, 0x6bbdd66bU, 0x6fb1de6fU, 0xc55491c5U,
    0x30506030U, 0x01030201U, 0x67a9ce67U, 0x2b7d562bU,
    0xfe19e7feU, 0xd762b5d7U, 0xabe64dabU, 0x769aec76U,
    0xca458fcaU, 0x829d1f82U, 0xc94089c9U, 0x7d87fa7dU,
    0xfa15effaU, 0x59ebb259U, 0x47c98e47U, 0xf00bfbf0U,
    0xadec41adU, 0xd467b3d4U, 0xa2fd5fa2U, 0xafea45afU,
    0x9cbf239cU, 0xa4f753a4U, 0x7296e472U, 0xc05b9bc0U,
    0xb7c275b7U, 0xfd1ce1fdU, 0x93ae3d93U, 0x266a4c26U,
    0x365a6c36U, 0x3f417e3fU, 0xf702f5f7U, 0xcc4f83ccU,
    0x345c6834U, 0xa5f451a5U, 0xe534d1e5U, 0xf108f9f1U,
    0x7193e271U, 0xd873abd8U, 0x31536231U, 0x153f2a15U,
    0x040c0804U, 0xc75295c7U, 0x23654623U, 0xc35e9dc3U,
    0x18283018U, 0x96a13796U, 0x050f0a05U, 0x9ab52f9aU,
    0x07090e07U, 0x12362412U, 0x809b1b80U, 0xe23ddfe2U,
    0xeb26cdebU, 0x27694e27U, 0xb2cd7fb2U, 0x759fea75U,
    0x091b1209U, 0x839e1d83U, 0x2c74582cU, 0x1a2e341aU,
    0x1b2d361bU, 0x6eb2dc6eU, 0x5aeeb45aU, 0xa0fb5ba0U,
    0x52f6a452U, 0x3b4d763bU, 0xd661b7d6U, 0xb3ce7db3U,
    0x297b5229U, 0xe33edde3U, 0x2f715e2fU, 0x84971384U,
    0x53f5a653U, 0xd168b9d1U, 0x00000000U, 0xed2cc1edU,
    0x20604020U, 0xfc1fe3fcU, 0xb1c879b1U, 0x5bedb65bU,
    0x6abed46aU, 0xcb468dcbU, 0xbed967beU, 0x394b7239U,
    0x4ade944aU, 0x4cd4984cU, 0x58e8b058U, 0xcf4a85cfU,
    0xd06bbbd0U, 0xef2ac5efU, 0xaae54faaU, 0xfb16edfbU,
    0x43c58643U, 0x4dd79a4dU, 0x33556633U, 0x85941185U,
    0x45cf8a45U, 0xf910e9f9U, 0x02060402U, 0x7f81fe7fU,
    0x50f0a050U, 0x3c44783cU, 0x9fba259fU, 0xa8e34ba8U,
    0x51f3a251U, 0xa3fe5da3U, 0x40c08040U, 0x8f8a058fU,
    0x92ad3f92U, 0x9dbc219dU, 0x38487038U, 0xf504f1f5U,
    0xbcdf63bcU, 0xb6c177b6U, 0xda75afdaU, 0x21634221U,
    0x10302010U, 0xff1ae5ffU, 0xf30efdf3U, 0xd26dbfd2U,
    0xcd4c81cdU, 0x0c14180cU, 0x13352613U, 0xec2fc3ecU,
    0x5fe1be5fU, 0x97a23597U, 0x44cc8844U, 0x17392e17U,
    0xc45793c4U, 0xa7f255a7U, 0x7e82fc7eU, 0x3d477a3dU,
    0x64acc864U, 0x5de7ba5dU, 0x192b3219U, 0x7395e673U,
    0x60a0c060U, 0x81981981U, 0x4fd19e4fU, 0xdc7fa3dcU,
    0x22664422U, 0x2a7e542aU, 0x90ab3b90U, 0x88830b88U,
    0x46ca8c46U, 0xee29c7eeU, 0xb8d36bb8U, 0x143c2814U,
    0xde79a7deU, 0x5ee2bc5eU, 0x0b1d160bU, 0xdb76addbU,
    0xe03bdbe0U, 0x32566432U, 0x3a4e743aU, 0x0a1e140aU,
    0x49db9249U, 0x060a0c06U, 0x246c4824U, 0x5ce4b85cU,
    0xc25d9fc2U, 0xd36ebdd3U, 0xacef43acU, 0x62a6c462U,
    0x91a83991U, 0x95a43195U, 0xe437d3e4U, 0x798bf279U,
    0xe732d5e7U, 0xc8438bc8U, 0x37596e37U, 0x6db7da6dU,
    0x8d8c018dU, 0xd564b1d5U, 0x4ed29c4eU, 0xa9e049a9U,
    0x6cb4d86cU, 0x56faac56U, 0xf407f3f4U, 0xea25cfeaU,
    0x65afca65U, 0x7a8ef47aU, 0xaee947aeU, 0x08181008U,
    0xbad56fbaU, 0x7888f078U, 0x256f4a25U, 0x2e725c2eU,
    0x1c24381cU, 0xa6f157a6U, 0xb4c773b4U, 0xc65197c6U,
    0xe823cbe8U, 0xdd7ca1ddU, 0x749ce874U, 0x213e1f1fU,
    0x4bdd964bU, 0xbddc61bdU, 0x8b860d8bU, 0x8a850f8aU,
    0x7090e070U, 0x3e427c3eU, 0xb5c471b5U, 0x66aacc66U,
    0x48d89048U, 0x03050603U, 0xf601f7f6U, 0x0e121c0eU,
    0x61a3c261U, 0x355f6a35U, 0x57f9ae57U, 0xb9d069b9U,
    0x86911786U, 0xc15899c1U, 0x1d273a1dU, 0x9eb9279eU,
    0xe138d9e1U, 0xf813ebf8U, 0x98b32b98U, 0x11332211U,
    0x69bbd269U, 0xd970a9d9U, 0x8e89078eU, 0x94a73394U,
    0x9bb62d9bU, 0x1e223c1eU, 0x87921587U, 0xe920c9e9U,
    0xce4987ceU, 0x55ffaa55U, 0x28785028U, 0xdf7aa5dfU,
    0x8c8f038cU, 0xa1f859a1U, 0x89800989U, 0x0d171a0dU,
    0xbfda65bfU, 0xe631d7e6U, 0x42c68442U, 0x68b8d068U,
    0x41c38241U, 0x99b02999U, 0x2d775a2dU, 0x0f111e0fU,
    0xb0cb7bb0U, 0x54fca854U, 0xbbd66dbbU, 0x163a2c16U};

__device__ __constant__ uint32_t T3[256] = {
    0x6363a5c6U, 0x7c7c84f8U, 0x777799eeU, 0x7b7b8df6U,
    0xf2f20dffU, 0x6b6bbdd6U, 0x6f6fb1deU, 0xc5c55491U,
    0x30305060U, 0x01010302U, 0x6767a9ceU, 0x2b2b7d56U,
    0xfefe19e7U, 0xd7d762b5U, 0xababe64dU, 0x76769aecU,
    0xcaca458fU, 0x82829d1fU, 0xc9c94089U, 0x7d7d87faU,
    0xfafa15efU, 0x5959ebb2U, 0x4747c98eU, 0xf0f00bfbU,
    0xadadec41U, 0xd4d467b3U, 0xa2a2fd5fU, 0xafafea45U,
    0x9c9cbf23U, 0xa4a4f753U, 0x727296e4U, 0xc0c05b9bU,
    0xb7b7c275U, 0xfdfd1ce1U, 0x9393ae3dU, 0x26266a4cU,
    0x36365a6cU, 0x3f3f417eU, 0xf7f702f5U, 0xcccc4f83U,
    0x34345c68U, 0xa5a5f451U, 0xe5e534d1U, 0xf1f108f9U,
    0x717193e2U, 0xd8d873abU, 0x31315362U, 0x15153f2aU,
    0x04040c08U, 0xc7c75295U, 0x23236546U, 0xc3c35e9dU,
    0x18182830U, 0x9696a137U, 0x05050f0aU, 0x9a9ab52fU,
    0x0707090eU, 0x12123624U, 0x80809b1bU, 0xe2e23ddfU,
    0xebeb26cdU, 0x2727694eU, 0xb2b2cd7fU, 0x75759feaU,
    0x09091b12U, 0x83839e1dU, 0x2c2c7458U, 0x1a1a2e34U,
    0x1b1b2d36U, 0x6e6eb2dcU, 0x5a5aeeb4U, 0xa0a0fb5bU,
    0x5252f6a4U, 0x3b3b4d76U, 0xd6d661b7U, 0xb3b3ce7dU,
    0x29297b52U, 0xe3e33eddU, 0x2f2f715eU, 0x84849713U,
    0x5353f5a6U, 0xd1d168b9U, 0x00000000U, 0xeded2cc1U,
    0x20206040U, 0xfcfc1fe3U, 0xb1b1c879U, 0x5b5bedb6U,
    0x6a6abed4U, 0xcbcb468dU, 0xbebed967U, 0x39394b72U,
    0x4a4ade94U, 0x4c4cd498U, 0x5858e8b0U, 0xcfcf4a85U,
    0xd0d06bbbU, 0xefef2ac5U, 0xaaaae54fU, 0xfbfb16edU,
    0x4343c586U, 0x4d4dd79aU, 0x33335566U, 0x85859411U,
    0x4545cf8aU, 0xf9f910e9U, 0x02020604U, 0x7f7f81feU,
    0x5050f0a0U, 0x3c3c4478U, 0x9f9fba25U, 0xa8a8e34bU,
    0x5151f3a2U, 0xa3a3fe5dU, 0x4040c080U, 0x8f8f8a05U,
    0x9292ad3fU, 0x9d9dbc21U, 0x38384870U, 0xf5f504f1U,
    0xbcbcdf63U, 0xb6b6c177U, 0xdada75afU, 0x21216342U,
    0x10103020U, 0xffff1ae5U, 0xf3f30efdU, 0xd2d26dbfU,
    0xcdcd4c81U, 0x0c0c1418U, 0x13133526U, 0xecec2fc3U,
    0x5f5fe1beU, 0x9797a235U, 0x4444cc88U, 0x1717392eU,
    0xc4c45793U, 0xa7a7f255U, 0x7e7e82fcU, 0x3d3d477aU,
    0x6464acc8U, 0x5d5de7baU, 0x19192b32U, 0x737395e6U,
    0x6060a0c0U, 0x81819819U, 0x4f4fd19eU, 0xdcdc7fa3U,
    0x22226644U, 0x2a2a7e54U, 0x9090ab3bU, 0x8888830bU,
    0x4646ca8cU, 0xeeee29c7U, 0xb8b8d36bU, 0x14143c28U,
    0xdede79a7U, 0x5e5ee2bcU, 0x0b0b1d16U, 0xdbdb76adU,
    0xe0e03bdbU, 0x32325664U, 0x3a3a4e74U, 0x0a0a1e14U,
    0x4949db92U, 0x06060a0cU, 0x24246c48U, 0x5c5ce4b8U,
    0xc2c25d9fU, 0xd3d36ebdU, 0xacacef43U, 0x6262a6c4U,
    0x9191a839U, 0x9595a431U, 0xe4e437d3U, 0x79798bf2U,
    0xe7e732d5U, 0xc8c8438bU, 0x3737596eU, 0x6d6db7daU,
    0x8d8d8c01U, 0xd5d564b1U, 0x4e4ed29cU, 0xa9a9e049U,
    0x6c6cb4d8U, 0x5656faacU, 0xf4f407f3U, 0xeaea25cfU,
    0x6565afcaU, 0x7a7a8ef4U, 0xaeaee947U, 0x08081810U,
    0xbabad56fU, 0x787888f0U, 0x25256f4aU, 0x2e2e725cU,
    0x1c1c2438U, 0xa6a6f157U, 0xb4b4c773U, 0xc6c65197U,
    0xe8e823cbU, 0xdddd7ca1U, 0x74749ce8U, 0x1f1f213eU,
    0x4b4bdd96U, 0xbdbddc61U, 0x8b8b860dU, 0x8a8a850fU,
    0x707090e0U, 0x3e3e427cU, 0xb5b5c471U, 0x6666aaccU,
    0x4848d890U, 0x03030506U, 0xf6f601f7U, 0x0e0e121cU,
    0x6161a3c2U, 0x35355f6aU, 0x5757f9aeU, 0xb9b9d069U,
    0x86869117U, 0xc1c15899U, 0x1d1d273aU, 0x9e9eb927U,
    0xe1e138d9U, 0xf8f813ebU, 0x9898b32bU, 0x11113322U,
    0x6969bbd2U, 0xd9d970a9U, 0x8e8e8907U, 0x9494a733U,
    0x9b9bb62dU, 0x1e1e223cU, 0x87879215U, 0xe9e920c9U,
    0xcece4987U, 0x5555ffaaU, 0x28287850U, 0xdfdf7aa5U,
    0x8c8c8f03U, 0xa1a1f859U, 0x89898009U, 0x0d0d171aU,
    0xbfbfda65U, 0xe6e631d7U, 0x4242c684U, 0x6868b8d0U,
    0x4141c382U, 0x9999b029U, 0x2d2d775aU, 0x0f0f111eU,
    0xb0b0cb7bU, 0x5454fca8U, 0xbbbbd66dU, 0x16163a2cU};

// 优化的字节代换 - 手动展开循环
__device__ void aes_subBytes_optimized(uint8_t *buf)
{
    buf[0] = sbox[buf[0]];
    buf[1] = sbox[buf[1]];
    buf[2] = sbox[buf[2]];
    buf[3] = sbox[buf[3]];
    buf[4] = sbox[buf[4]];
    buf[5] = sbox[buf[5]];
    buf[6] = sbox[buf[6]];
    buf[7] = sbox[buf[7]];
    buf[8] = sbox[buf[8]];
    buf[9] = sbox[buf[9]];
    buf[10] = sbox[buf[10]];
    buf[11] = sbox[buf[11]];
    buf[12] = sbox[buf[12]];
    buf[13] = sbox[buf[13]];
    buf[14] = sbox[buf[14]];
    buf[15] = sbox[buf[15]];
}

// 优化的行移位
__device__ void aes_shiftRows_optimized(uint8_t *buf)
{
    uint8_t temp1 = buf[1];
    buf[1] = buf[5];
    buf[5] = buf[9];
    buf[9] = buf[13];
    buf[13] = temp1;

    // 第2行: 左移2字节
    uint8_t temp2a = buf[2];
    uint8_t temp2b = buf[6];
    buf[2] = buf[10];
    buf[6] = buf[14];
    buf[10] = temp2a;
    buf[14] = temp2b;

    // 第3行: 左移3字节
    uint8_t temp3 = buf[15];
    buf[15] = buf[11];
    buf[11] = buf[7];
    buf[7] = buf[3];
    buf[3] = temp3;
}

// 优化的轮密钥加 - 使用向量化操作
__device__ void aes_addRoundKey_optimized(uint8_t *buf, const uint8_t *key, uint8_t r)
{
    const uint32_t *round_key = (const uint32_t *)(key + 16 * r);
    uint32_t *state = (uint32_t *)buf;

    // 使用32位操作减少指令数
    state[0] ^= round_key[0];
    state[1] ^= round_key[1];
    state[2] ^= round_key[2];
    state[3] ^= round_key[3];
}

// 使用共享内存T表的轮函数
__device__ void t_table_round_shared(uint8_t *state, const uint8_t *key, int round,
                                     const uint32_t *shared_T0, const uint32_t *shared_T1,
                                     const uint32_t *shared_T2, const uint32_t *shared_T3)
{
    uint32_t s0, s1, s2, s3;

    s0 = ((uint32_t)state[0]) | ((uint32_t)state[1] << 8) |
         ((uint32_t)state[2] << 16) | ((uint32_t)state[3] << 24);
    s1 = ((uint32_t)state[4]) | ((uint32_t)state[5] << 8) |
         ((uint32_t)state[6] << 16) | ((uint32_t)state[7] << 24);
    s2 = ((uint32_t)state[8]) | ((uint32_t)state[9] << 8) |
         ((uint32_t)state[10] << 16) | ((uint32_t)state[11] << 24);
    s3 = ((uint32_t)state[12]) | ((uint32_t)state[13] << 8) |
         ((uint32_t)state[14] << 16) | ((uint32_t)state[15] << 24);

    const uint32_t *round_key = (const uint32_t *)(key + round * 16);
    uint32_t rk0 = round_key[0];
    uint32_t rk1 = round_key[1];
    uint32_t rk2 = round_key[2];
    uint32_t rk3 = round_key[3];

    // 使用共享内存访问T表
    uint32_t t0 = shared_T0[(s0 >> 0) & 0xFF] ^
                  shared_T1[(s1 >> 8) & 0xFF] ^
                  shared_T2[(s2 >> 16) & 0xFF] ^
                  shared_T3[(s3 >> 24) & 0xFF] ^ rk0;

    uint32_t t1 = shared_T0[(s1 >> 0) & 0xFF] ^
                  shared_T1[(s2 >> 8) & 0xFF] ^
                  shared_T2[(s3 >> 16) & 0xFF] ^
                  shared_T3[(s0 >> 24) & 0xFF] ^ rk1;

    uint32_t t2 = shared_T0[(s2 >> 0) & 0xFF] ^
                  shared_T1[(s3 >> 8) & 0xFF] ^
                  shared_T2[(s0 >> 16) & 0xFF] ^
                  shared_T3[(s1 >> 24) & 0xFF] ^ rk2;

    uint32_t t3 = shared_T0[(s3 >> 0) & 0xFF] ^
                  shared_T1[(s0 >> 8) & 0xFF] ^
                  shared_T2[(s1 >> 16) & 0xFF] ^
                  shared_T3[(s2 >> 24) & 0xFF] ^ rk3;

    uint32_t *result = (uint32_t *)state;
    result[0] = t0;
    result[1] = t1;
    result[2] = t2;
    result[3] = t3;
}

// 自动三维网格分配函数 - 完整修正版本
void calculate_3d_grid_dimensions(unsigned long total_blocks, dim3 &grid_dim, int block_size = 1024)
{
    // 设置各维度的最大值
    const int max_x = 65535, max_y = 65535, max_z = 65535;

    // 如果总块数很小，直接使用一维网格
    if (total_blocks <= (unsigned long)max_x)
    {
        grid_dim.x = (int)total_blocks;
        grid_dim.y = 1;
        grid_dim.z = 1;
        printf("Using 1D grid: (%d, 1, 1) for %lu blocks\n", grid_dim.x, total_blocks);
        return;
    }

    // 计算平衡的三维分配
    // 先尝试将总块数均匀分配到三维
    unsigned long approx_cube_root = (unsigned long)pow((double)total_blocks, 1.0 / 3.0) + 1;

    // 分配第一维
    grid_dim.x = (approx_cube_root > (unsigned long)max_x) ? max_x : (int)approx_cube_root;

    // 计算剩余需要的块数
    unsigned long remaining_after_x = (total_blocks + grid_dim.x - 1) / grid_dim.x;

    // 分配第二维
    unsigned long approx_sqrt_remaining = (unsigned long)sqrt((double)remaining_after_x) + 1;
    grid_dim.y = (approx_sqrt_remaining > (unsigned long)max_y) ? max_y : (int)approx_sqrt_remaining;

    // 计算第三维
    unsigned long blocks_xy = (unsigned long)grid_dim.x * grid_dim.y;
    grid_dim.z = (total_blocks + blocks_xy - 1) / blocks_xy;

    // 确保维度不超过限制
    if (grid_dim.z > max_z)
    {
        // 重新平衡：使用最大的二维网格
        grid_dim.x = max_x;
        grid_dim.y = max_y;
        blocks_xy = (unsigned long)grid_dim.x * grid_dim.y;
        grid_dim.z = (total_blocks + blocks_xy - 1) / blocks_xy;

        if (grid_dim.z > max_z)
        {
            printf("Warning: Cannot fit all blocks into 3D grid. Truncating z-dimension from %d to %d\n",
                   grid_dim.z, max_z);
            grid_dim.z = max_z;
        }
    }

    unsigned long total_grid_capacity = (unsigned long)grid_dim.x * grid_dim.y * grid_dim.z * block_size;
    unsigned long total_needed_blocks = total_blocks;

    printf("3D Grid configuration: (%d, %d, %d) * %d threads/block\n",
           grid_dim.x, grid_dim.y, grid_dim.z, block_size);
    printf("Grid capacity: %lu blocks, Needed: %lu blocks\n",
           total_grid_capacity / block_size, total_needed_blocks);

    if (total_grid_capacity < total_needed_blocks * block_size)
    {
        printf("Warning: Grid may not process all blocks (%.1f%% coverage)\n",
               (double)total_grid_capacity * 100.0 / (total_needed_blocks * block_size));
    }
}

// 使用共享内存T表的AES加密内核
__global__ void aes128_encrypt_ecb_t_table_shared(uint8_t *buf_d, unsigned long numbytes, uint8_t *key)
{
    // 声明共享内存中的T表
    extern __shared__ uint32_t shared_Tables[];
    uint32_t *shared_T0 = shared_Tables;
    uint32_t *shared_T1 = shared_T0 + 256;
    uint32_t *shared_T2 = shared_T1 + 256;
    uint32_t *shared_T3 = shared_T2 + 256;

    // 初始化共享内存中的T表
    int tid = threadIdx.x;
    int threads = blockDim.x;

    for (int i = tid; i < 256; i += threads)
    {
        shared_T0[i] = T0[i];
        shared_T1[i] = T1[i];
        shared_T2[i] = T2[i];
        shared_T3[i] = T3[i];
    }
    __syncthreads();

    // 三维网格索引计算
    unsigned long block_index = blockIdx.z * (gridDim.x * gridDim.y) +
                                blockIdx.y * gridDim.x +
                                blockIdx.x;
    unsigned long thread_index = block_index * blockDim.x + threadIdx.x;
    unsigned long offset = thread_index * AES_BLOCK_SIZE;

    if (offset >= numbytes)
        return;

    uint8_t buf_t[AES_BLOCK_SIZE];
    uint32_t *src = (uint32_t *)(buf_d + offset);
    uint32_t *dst = (uint32_t *)buf_t;

    // 合并内存读取
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];
    dst[3] = src[3];

    aes_addRoundKey_optimized(buf_t, key, 0);

    // 使用共享内存T表
    for (int i = 1; i <= 9; i++)
    {
        t_table_round_shared(buf_t, key, i, shared_T0, shared_T1, shared_T2, shared_T3);
    }

    aes_subBytes_optimized(buf_t);
    aes_shiftRows_optimized(buf_t);
    aes_addRoundKey_optimized(buf_t, key, 10);

    // 合并内存写入
    src[0] = dst[0];
    src[1] = dst[1];
    src[2] = dst[2];
    src[3] = dst[3];
}

// GF(2^8)上的乘法 - 主机版本
uint8_t multiply_host(uint8_t a, uint8_t b)
{
    uint8_t tmp = a;
    uint8_t result = 0;
    if ((b & 1) == 1)
        result = a;
    for (int i = 1; i < 8; i++)
    {
        if (tmp & 0x80)
            tmp = (uint8_t)((tmp << 1) ^ 0x1b);
        else
            tmp = (uint8_t)(tmp << 1);
        b = (uint8_t)((b & 0xff) >> 1);
        if ((b & 1) == 1)
            result ^= tmp;
    }
    return result;
}

// 字循环 用于密钥扩展
void rot_word(uint8_t *w)
{
    uint8_t tmp = w[0];
    for (int i = 0; i < 3; i++)
    {
        w[i] = w[i + 1];
    }
    w[3] = tmp;
}

// 字节代换 用于密钥扩展
void sub_word(uint8_t *w)
{
    for (int i = 0; i < 4; i++)
    {
        w[i] = s_box[w[i]];
    }
}

// 密钥扩展 - AES-128
void aes_key_expansion(uint8_t *key, uint8_t *w)
{
    uint8_t tmp[4];
    uint8_t RC[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};
    int Nk = 4;   // AES-128: 4个字
    int len = 44; // AES-128: 44个字 (11轮 * 4个字/轮)

    for (int i = 0; i < Nk; i++)
    {
        w[4 * i + 0] = key[4 * i + 0];
        w[4 * i + 1] = key[4 * i + 1];
        w[4 * i + 2] = key[4 * i + 2];
        w[4 * i + 3] = key[4 * i + 3];
    }

    for (int i = Nk; i < len; i++)
    {
        tmp[0] = w[4 * (i - 1) + 0];
        tmp[1] = w[4 * (i - 1) + 1];
        tmp[2] = w[4 * (i - 1) + 2];
        tmp[3] = w[4 * (i - 1) + 3];

        if (i % Nk == 0)
        {
            rot_word(tmp);
            sub_word(tmp);
            tmp[0] ^= RC[i / Nk];
        }

        w[4 * i + 0] = w[4 * (i - Nk) + 0] ^ tmp[0];
        w[4 * i + 1] = w[4 * (i - Nk) + 1] ^ tmp[1];
        w[4 * i + 2] = w[4 * (i - Nk) + 2] ^ tmp[2];
        w[4 * i + 3] = w[4 * (i - Nk) + 3] ^ tmp[3];
    }
}

// 初始化T表
void initT_tables()
{
    uint8_t matrix[4][4] = {
        {2, 1, 1, 3},
        {3, 2, 1, 1},
        {1, 3, 2, 1},
        {1, 1, 3, 2}};

    // 在主机内存中计算T表
    uint32_t h_T0[256], h_T1[256], h_T2[256], h_T3[256];

    for (int i = 0; i < 256; i++)
    {
        h_T0[i] = 0;
        h_T1[i] = 0;
        h_T2[i] = 0;
        h_T3[i] = 0;

        for (int j = 0; j < 4; j++)
        {
            uint8_t val = multiply_host(s_box[i], matrix[0][j]);
            h_T0[i] |= (val << (8 * j));

            val = multiply_host(s_box[i], matrix[1][j]);
            h_T1[i] |= (val << (8 * j));

            val = multiply_host(s_box[i], matrix[2][j]);
            h_T2[i] |= (val << (8 * j));

            val = multiply_host(s_box[i], matrix[3][j]);
            h_T3[i] |= (val << (8 * j));
        }
    }

    // 复制到设备常量内存
    cudaMemcpyToSymbol(T0, h_T0, sizeof(h_T0));
    cudaMemcpyToSymbol(T1, h_T1, sizeof(h_T1));
    cudaMemcpyToSymbol(T2, h_T2, sizeof(h_T2));
    cudaMemcpyToSymbol(T3, h_T3, sizeof(h_T3));
}

// 使用优化的T表法的AES加密
void encrypt_aes_t_table_optimized(uint8_t *key, uint8_t *buf, unsigned long numbytes)
{
    uint8_t *buf_d;
    uint8_t *w;

    printf("\nBeginning optimized AES-128 encryption with T-tables\n");

    // 初始化T表
    initT_tables();

    // 为扩展后密钥分配内存空间
    w = (uint8_t *)malloc(176 * sizeof(uint8_t));
    if (w == NULL)
    {
        printf("Memory allocation failed for expanded key\n");
        return;
    }

    // 扩展密钥
    aes_key_expansion(key, w);

    // 为数据和扩展后的密钥分配显存空间
    cudaError_t err = cudaMalloc((void **)&buf_d, numbytes);
    if (err != cudaSuccess)
    {
        printf("CUDA malloc failed for buffer: %s\n", cudaGetErrorString(err));
        free(w);
        return;
    }

    uint8_t *w_d;
    err = cudaMalloc((void **)&w_d, 176 * sizeof(uint8_t));
    if (err != cudaSuccess)
    {
        printf("CUDA malloc failed for key: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        return;
    }

    // 创建计时事件
    cudaEvent_t start1, stop1;
    cudaEventCreate(&start1);
    cudaEventCreate(&stop1);

    // 数据传输到GPU
    err = cudaMemcpy(buf_d, buf, numbytes, cudaMemcpyHostToDevice);
    if (err != cudaSuccess)
    {
        printf("CUDA memcpy failed for buffer: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    err = cudaMemcpy(w_d, w, 176 * sizeof(uint8_t), cudaMemcpyHostToDevice);
    if (err != cudaSuccess)
    {
        printf("CUDA memcpy failed for key: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    // 计算GRIDSIZE与BLOCKSIZE - 使用三维网格
    unsigned long num_blocks = (numbytes + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
    int threads_per_block = calculate_optimal_threads();

    // 使用三维网格
    dim3 gridDim;
    calculate_3d_grid_dimensions(num_blocks, gridDim, threads_per_block);

    printf("Using 3D grid: (%d, %d, %d) with %d threads/block\n",
           gridDim.x, gridDim.y, gridDim.z, threads_per_block);
    printf("Total blocks to process: %lu\n", num_blocks);

    // 记录开始时间（仅内核执行时间）
    cudaEventRecord(start1);

    // 使用共享内存版本 - 三维网格
    size_t shared_mem_size = 4 * 256 * sizeof(uint32_t);
    aes128_encrypt_ecb_t_table_shared<<<gridDim, threads_per_block, shared_mem_size>>>(
        buf_d, numbytes, w_d);

    err = cudaGetLastError();
    if (err != cudaSuccess)
    {
        printf("CUDA kernel error: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    // 记录结束时间
    cudaEventRecord(stop1);
    cudaEventSynchronize(stop1);

    // 数据传输回主机
    err = cudaMemcpy(buf, buf_d, numbytes, cudaMemcpyDeviceToHost);
    if (err != cudaSuccess)
    {
        printf("CUDA memcpy back failed: %s\n", cudaGetErrorString(err));
    }

    // 计算时间
    float msecTotal1;
    cudaEventElapsedTime(&msecTotal1, start1, stop1);
    float total = msecTotal1 / 1000.0f;
    printf("Encryption time: %.9f seconds\n", total);
    printf("Throughput: %f Gbps\n", (numbytes / total) / (1024 * 1024 * 1024) * 8);

    free(w);
    cudaFree(buf_d);
    cudaFree(w_d);
    cudaEventDestroy(start1);
    cudaEventDestroy(stop1);
}

// GPU初始化
__global__ void GPU_init() {}

void GenerateRandomKey(uint8_t *key, int length)
{
    srand((unsigned int)time(NULL));
    for (int i = 0; i < length; i++)
    {
        key[i] = rand() % 256;
    }
}

int hexStringToBytes(const char *hexString, uint8_t *bytes, int maxLength)
{
    int len = strlen(hexString);
    if (len % 2 != 0 || len / 2 > maxLength)
    {
        return -1;
    }

    for (int i = 0; i < len / 2; i++)
    {
        sscanf(hexString + 2 * i, "%2hhx", &bytes[i]);
    }
    return len / 2;
}

void printUsage(const char *programName)
{
    printf("Usage: %s input_file [-K key] [output_file]\n", programName);
    printf("  input_file   - File to encrypt\n");
    printf("  -K key       - 16-byte hexadecimal key (32 hex characters)\n");
    printf("                If not provided, a random key will be generated\n");
    printf("  output_file  - Output file for ciphertext (default: cipher.bin)\n");
}

int main(int argc, char **argv)
{
    FILE *file;
    uint8_t *buf;
    unsigned long numbytes;
    const char *input_file = NULL;
    const char *output_file = "cipher.bin";
    int padding;

    uint8_t key[16];
    int useCustomKey = 0;

    // 解析命令行参数
    if (argc < 2)
    {
        printUsage(argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-K") == 0)
        {
            if (i + 1 < argc)
            {
                const char *keyStr = argv[i + 1];
                if (strlen(keyStr) == 32)
                {
                    if (hexStringToBytes(keyStr, key, 16) == 16)
                    {
                        useCustomKey = 1;
                        i++;
                    }
                    else
                    {
                        printf("Error: Invalid hexadecimal key format\n");
                        return 1;
                    }
                }
                else
                {
                    printf("Error: Key must be 32 hexadecimal characters (16 bytes)\n");
                    return 1;
                }
            }
            else
            {
                printf("Error: -K option requires a key value\n");
                return 1;
            }
        }
        else
        {
            if (input_file == NULL)
            {
                input_file = argv[i];
            }
            else if (strcmp(output_file, "cipher.bin") == 0)
            {
                output_file = argv[i];
            }
        }
    }

    if (input_file == NULL)
    {
        printUsage(argv[0]);
        return 1;
    }

    if (!useCustomKey)
    {
        GenerateRandomKey(key, 16);
        printf("Generated random key: ");
        for (int i = 0; i < 16; i++)
        {
            printf("%02x", key[i]);
        }
        printf("\n");
    }
    else
    {
        printf("Using custom key: ");
        for (int i = 0; i < 16; i++)
        {
            printf("%02x", key[i]);
        }
        printf("\n");
    }

    // GPU设置检查
    int deviceCount = 0;
    cudaError_t error_id = cudaGetDeviceCount(&deviceCount);
    if (error_id != cudaSuccess)
    {
        printf("Error: %s\n", cudaGetErrorString(error_id));
        printf("Exiting...\n");
        exit(EXIT_FAILURE);
    }
    if (deviceCount == 0)
    {
        printf("There are no available device(s) that support CUDA\n");
        exit(EXIT_FAILURE);
    }

    // 打开文件
    file = fopen(input_file, "rb");
    if (file == NULL)
    {
        printf("File %s doesn't exist\n", input_file);
        exit(1);
    }
    printf("Opened file: %s\n", input_file);
    fseek(file, 0L, SEEK_END);
    numbytes = ftell(file);
    printf("File size: %lu bytes\n", numbytes);

    // 读取文件数据
    fseek(file, 0L, SEEK_SET);
    buf = (uint8_t *)malloc(numbytes * sizeof(uint8_t));
    if (buf == NULL)
    {
        printf("Memory allocation failed\n");
        fclose(file);
        exit(1);
    }
    if (fread(buf, 1, numbytes, file) != numbytes)
    {
        printf("Unable to read all bytes from file %s\n", input_file);
        fclose(file);
        free(buf);
        exit(EXIT_FAILURE);
    }
    fclose(file);

    // PKCS#7 填充
    padding = AES_BLOCK_SIZE - (numbytes % AES_BLOCK_SIZE);
    uint8_t *padded_buf = (uint8_t *)malloc(numbytes + padding);
    if (padded_buf == NULL)
    {
        printf("Memory allocation failed for padded buffer\n");
        free(buf);
        exit(1);
    }
    memcpy(padded_buf, buf, numbytes);
    for (int i = 0; i < padding; i++)
    {
        padded_buf[numbytes + i] = (uint8_t)padding;
    }
    free(buf);
    buf = padded_buf;
    unsigned long padded_numbytes = numbytes + padding;
    printf("Added %d bytes PKCS#7 padding, new size: %lu bytes\n", padding, padded_numbytes);

    // GPU初始化
    GPU_init<<<1, 1>>>(); // 预热GPU
    cudaDeviceSynchronize();

    // 使用优化的T表法进行加密
    encrypt_aes_t_table_optimized(key, buf, padded_numbytes);

    // 将加密后的数据写入输出文件
    file = fopen(output_file, "wb");
    if (file == NULL)
    {
        printf("Failed to open output file %s\n", output_file);
        free(buf);
        exit(1);
    }
    fwrite(buf, 1, padded_numbytes, file);
    fclose(file);
    printf("Ciphertext saved to %s\n", output_file);

    free(buf);

    printf("Optimized AES-128 encryption completed successfully!\n");
    return 0;
}