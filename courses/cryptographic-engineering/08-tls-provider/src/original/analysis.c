#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

// Linux 下定义 pack
#pragma pack(push, 1)

typedef struct {
    uint16_t ms;
    uint8_t  min;
    uint8_t  hour;
    uint8_t  day;
    uint8_t  month;
    uint8_t  year;
} CP56Time2a;

typedef struct {
    uint8_t startByte;
    uint8_t length;
    uint8_t ctrl[4];
    uint8_t typeId;
    uint8_t vsq;
    uint8_t cot[2];
    uint8_t commonAddr[2];
    uint8_t ioa[3];
    float   value;
    uint8_t qds;
    CP56Time2a time;
} IEC104_Fixed_Packet;

#pragma pack(pop)

void FormatCP56Time(CP56Time2a t, char* outStr) {
    uint8_t realMin = t.min & 0x3F;
    uint8_t realHour = t.hour & 0x1F;
    uint16_t realMs = t.ms;

    sprintf(outStr, "20%02d-%02d-%02d %02d:%02d:%02d.%03d",
        t.year, t.month, t.day,
        realHour, realMin, realMs / 1000, realMs % 1000);
}

void ParseFile(const char* inputPath, const char* filename, const char* outputFolder) {
    FILE* fpIn = fopen(inputPath, "r");
    if (!fpIn) return;

    uint8_t buffer[256];
    int len = 0;
    unsigned int tempVal; 
    while (fscanf(fpIn, "%x", &tempVal) == 1 && len < 256) {
        buffer[len++] = (uint8_t)tempVal;
    }
    fclose(fpIn);

    if (len == 0) return;

    // 1. 初步检查启动符
    if (buffer[0] != 0x68) return; 

    IEC104_Fixed_Packet* packet = (IEC104_Fixed_Packet*)buffer;
    
    // 2. 获取公共地址
    uint16_t addr = packet->commonAddr[0] | (packet->commonAddr[1] << 8);

    // 3. 自动识别站点名称
    const char* stationName;
    char filePrefix[32];

    if (addr == 1) {
        stationName = "郑州变电站";
        strcpy(filePrefix, "郑州");
    } else if (addr == 2) {
        stationName = "新乡变电站";
        strcpy(filePrefix, "新乡");
    } else {
        stationName = "未知站点";
        sprintf(filePrefix, "未知(%d)", addr);
    }

    // 4. 构造输出路径：data/解析结果_站点名_原文件名
    char outPath[512];
    sprintf(outPath, "%s/解析结果_%s_%s", outputFolder, filePrefix, filename);

    FILE* fpOut = fopen(outPath, "w");
    if (!fpOut) {
        // 静默模式：无法创建文件时不输出错误
        return;
    }

    fprintf(fpOut, "源文件名: %s\n", filename);
    fprintf(fpOut, "自动识别归属: %s (地址=%d)\n", stationName, addr);
    fprintf(fpOut, "解析详情:\n\n");

    uint16_t ns_raw = packet->ctrl[0] | (packet->ctrl[1] << 8);
    uint16_t nr_raw = packet->ctrl[2] | (packet->ctrl[3] << 8);
    fprintf(fpOut, "  [APCI] 报文长度: %d\n", packet->length);
    fprintf(fpOut, "  [APCI] 发送序号: %d\n", ns_raw >> 1);
    fprintf(fpOut, "  [APCI] 接收序号: %d\n", nr_raw >> 1);
    fprintf(fpOut, "  [ASDU] 类型标识: %d ", packet->typeId);

    if (packet->typeId == 36) {
        fprintf(fpOut, "(带时标的短浮点数)\n");

        uint16_t cot = packet->cot[0] | (packet->cot[1] << 8);
        const char* cotDesc = "未知";
        if (cot == 1) cotDesc = "周期上送";
        else if (cot == 3) cotDesc = "突发上送";

        fprintf(fpOut, "  [ASDU] 传送原因: %d [%s]\n", cot, cotDesc);
        fprintf(fpOut, "  [ASDU] 公共地址: %d [%s]\n", addr, stationName);

        uint32_t ioa = packet->ioa[0] | (packet->ioa[1] << 8) | (packet->ioa[2] << 16);
        char timeStr[64];
        FormatCP56Time(packet->time, timeStr);

        fprintf(fpOut, "  ------------------------------\n");
        fprintf(fpOut, "  [数据] 测点地址: %d\n", ioa);
        fprintf(fpOut, "  [数据] 测量数值: %.2f kV\n", packet->value);

        const char* qdsDesc = "有效";
        if (packet->qds & 0x80) {
            qdsDesc = "无效";
        }
        fprintf(fpOut, "  [数据] 质量描述: 0x%02X [%s]\n", packet->qds, qdsDesc);
        fprintf(fpOut, "  [数据] 时间标签: %s\n", timeStr);
    }
    else {
        fprintf(fpOut, "(未知类型，本程序仅支持解析 Type 36)\n");
    }

    fclose(fpOut);
}

int main() {
    const char* inputFolder = "server_storage";
    const char* outputFolder = "data"; 

    // Linux 创建 data 目录
    struct stat st = {0};
    if (stat(outputFolder, &st) == -1) {
        mkdir(outputFolder, 0755);
    }

    DIR *d;
    struct dirent *dir;
    d = opendir(inputFolder);

    if (!d) {
        // 静默模式：找不到文件夹直接退出，不报错
        return 1;
    }

    while ((dir = readdir(d)) != NULL) {
        // 跳过 . 和 ..
        if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0) {
            continue;
        }

        char fullPath[512];
        snprintf(fullPath, sizeof(fullPath), "%s/%s", inputFolder, dir->d_name);

        struct stat path_stat;
        stat(fullPath, &path_stat);
        
        // 确保是文件
        if (S_ISREG(path_stat.st_mode)) {
             if(strstr(dir->d_name, ".txt")) {
                ParseFile(fullPath, dir->d_name, outputFolder);
             }
        }
    }

    closedir(d);
    return 0;
}
