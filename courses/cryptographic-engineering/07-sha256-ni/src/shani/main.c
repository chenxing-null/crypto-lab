#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include "sha256.h"

// 定义读取文件的缓冲区大小
#define BUFFER_SIZE (32 * 1024)

void print_usage(const char* program_name) {
    printf("Usage: %s <filename>\n", program_name);
    printf("Calculate SHA256 hash of a file.\n");
}

int main(int argc, char* argv[]) {

    // 读取命令行参数
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char* filename = argv[1];

    // 以二进制只读模式打开文件
    FILE* file = fopen(filename, "rb");
    if (!file) {
        fprintf(stderr, "Error opening file '%s': %s\n", filename, strerror(errno));
        return 1;
    }

    // 读取文件之后从上下文初始化开始计时
    struct timespec start, end;
    double time_used;
    clock_gettime(CLOCK_MONOTONIC, &start);
    // 初始化 SHA256 上下文
    SHA256_CTX ctx;
    SHA256_Init(&ctx);

    // 分块读取并更新哈希
    unsigned char buffer[BUFFER_SIZE];
    size_t bytesRead;

    while ((bytesRead = fread(buffer, 1, BUFFER_SIZE, file)) > 0) {
        SHA256_Update(&ctx, buffer, bytesRead);
    }

    // 检查是否发生读取错误
    if (ferror(file)) {
        fprintf(stderr, "Error reading file: %s\n", filename);
        fclose(file);
        return 1;
    }

    // 计算最终结果
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &ctx);
    // 完成最终哈希值提取后结束计时
    clock_gettime(CLOCK_MONOTONIC, &end);
    fclose(file);

    // 打印结果 sha256(filename)= xxx
    printf("sha256(%s)= ", filename);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        printf("%02x", digest[i]);
    }
    // 计算从上下文初始化到哈希值提取完毕所消耗的时间
    time_used = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1000000000.0;
    printf("\nCPU-Time:%.6f s\n", time_used);

    return 0;
}