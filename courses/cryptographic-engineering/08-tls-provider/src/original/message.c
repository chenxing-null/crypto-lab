#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>     // 用于 sleep
#include <sys/stat.h>   // 用于 mkdir
#include <sys/types.h>  // 用于 mkdir

// ==========================================
// 1. 基础定义与协议结构
// ==========================================
#pragma pack(push, 1)

typedef struct {
    uint16_t ms; uint8_t min; uint8_t hour; uint8_t day; uint8_t month; uint8_t year;
} CP56Time2a;

typedef struct {
    uint8_t startByte; uint8_t length; uint8_t ctrl[4];
} APCI;

typedef struct {
    uint8_t typeId; uint8_t vsq; uint8_t cot[2]; uint8_t commonAddr[2];
} ASDU_Header;

typedef struct {
    uint8_t ioa[3]; float value; uint8_t qds; CP56Time2a time;
} InfoObject_FloatTime;

typedef struct {
    APCI apci; ASDU_Header asduHeader; InfoObject_FloatTime payload;
} IEC104_Packet;
#pragma pack(pop)

#define COT_PERIODIC    1
#define COT_SPONTANEOUS 3
#define QDS_GOOD        0x00
#define QDS_INVALID     0x80

typedef struct {
    char name[32];
    uint16_t asduAddr;
    uint16_t n_s;
    uint16_t n_r;
} SubstationContext;

// ==========================================
// 2. Linux 特定辅助函数
// ==========================================

CP56Time2a GetCurrentCP56Time() {
    CP56Time2a cpTime;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts); // Linux 获取高精度时间
    struct tm* timeinfo = localtime(&ts.tv_sec);

    cpTime.ms = (uint16_t)((timeinfo->tm_sec * 1000) + (ts.tv_nsec / 1000000));
    cpTime.min = (uint8_t)timeinfo->tm_min;
    cpTime.hour = (uint8_t)timeinfo->tm_hour;
    cpTime.day = (uint8_t)timeinfo->tm_mday;
    cpTime.month = (uint8_t)(timeinfo->tm_mon + 1);
    cpTime.year = (uint8_t)(timeinfo->tm_year % 100);

    return cpTime;
}

void SleepSeconds(int seconds) {
    sleep(seconds);
}

void SavePacketToFile(const char* stationName, uint8_t* buffer, int len) {
    time_t now;
    struct tm* timeinfo;
    char filename[256];
    time(&now);
    timeinfo = localtime(&now);

    sprintf(filename, "client_upload/%s_%04d%02d%02d_%02d%02d%02d.txt",
        stationName,
        timeinfo->tm_year + 1900, timeinfo->tm_mon + 1, timeinfo->tm_mday,
        timeinfo->tm_hour, timeinfo->tm_min, timeinfo->tm_sec);

    FILE* fp = fopen(filename, "w");
    if (fp == NULL) {
        printf("错误: 无法写入 %s (请检查文件夹是否存在)\n", filename);
        return;
    }
    for (int i = 0; i < len; i++) fprintf(fp, "%02X ", buffer[i]);
    fprintf(fp, "\n");
    fclose(fp);
    printf("已生成报文: %s\n", filename);
}

// ==========================================
// 3. 核心生成逻辑
// ==========================================

int GenerateTelemetryPacket(uint8_t* buffer, uint16_t n_s, uint16_t n_r, uint16_t commonAddr,
    float voltageValue, uint16_t cot_reason, uint8_t qds_status) {
    IEC104_Packet packet;
    memset(&packet, 0, sizeof(packet));

    packet.apci.startByte = 0x68;
    uint16_t ns_shifted = n_s << 1;
    uint16_t nr_shifted = n_r << 1;
    packet.apci.ctrl[0] = (uint8_t)(ns_shifted & 0xFF);
    packet.apci.ctrl[1] = (uint8_t)((ns_shifted >> 8) & 0xFF);
    packet.apci.ctrl[2] = (uint8_t)(nr_shifted & 0xFF);
    packet.apci.ctrl[3] = (uint8_t)((nr_shifted >> 8) & 0xFF);

    packet.asduHeader.typeId = 36;
    packet.asduHeader.vsq = 1;
    packet.asduHeader.cot[0] = (uint8_t)(cot_reason & 0xFF);
    packet.asduHeader.cot[1] = (uint8_t)((cot_reason >> 8) & 0xFF);

    packet.asduHeader.commonAddr[0] = (uint8_t)(commonAddr & 0xFF);
    packet.asduHeader.commonAddr[1] = (uint8_t)((commonAddr >> 8) & 0xFF);

    uint32_t ioa_val = 1001;
    packet.payload.ioa[0] = (uint8_t)(ioa_val & 0xFF);
    packet.payload.ioa[1] = (uint8_t)((ioa_val >> 8) & 0xFF);
    packet.payload.ioa[2] = (uint8_t)((ioa_val >> 16) & 0xFF);
    packet.payload.value = voltageValue;
    packet.payload.qds = qds_status;
    packet.payload.time = GetCurrentCP56Time();

    int asduLen = sizeof(ASDU_Header) + sizeof(InfoObject_FloatTime);
    packet.apci.length = (uint8_t)(4 + asduLen);

    memcpy(buffer, &packet, sizeof(packet));
    return sizeof(packet);
}

void SimulateStationLogic(SubstationContext* ctx) {
    uint8_t buffer[256];

    int scenario = rand() % 100;
    uint16_t currentCOT;
    uint8_t  currentQDS;
    float    currentVoltage;

    if (scenario < 5) {
        currentVoltage = 0.0f;
        currentQDS = QDS_INVALID;
        currentCOT = COT_SPONTANEOUS;
        printf("[%s] 状态: 发生故障\n", ctx->name);
    }
    else if (scenario < 20) {
        currentVoltage = 220.0f + (rand() % 50 - 25);
        currentQDS = QDS_GOOD;
        currentCOT = COT_SPONTANEOUS;
        printf("[%s] 状态: 电压突变\n", ctx->name);
    }
    else {
        currentVoltage = 220.0f + ((float)(rand() % 100) / 100.0f);
        currentQDS = QDS_GOOD;
        currentCOT = COT_PERIODIC;
        printf("[%s] 状态: 周期上送\n", ctx->name);
    }

    if (rand() % 3 == 0) ctx->n_r += (rand() % 3);

    int len = GenerateTelemetryPacket(buffer, ctx->n_s, ctx->n_r, ctx->asduAddr,
        currentVoltage, currentCOT, currentQDS);

    SavePacketToFile(ctx->name, buffer, len);

    ctx->n_s++;
    if (ctx->n_s > 32767) ctx->n_s = 0;
}

int main() {
    srand((unsigned int)time(NULL));

    const char* targetFolder = "client_upload";

    // [修改点]：Linux 创建目录，权限 0777
    struct stat st = {0};
    if (stat(targetFolder, &st) == -1) {
        if (mkdir(targetFolder, 0777) == 0) {
            printf("已创建目录: %s\n", targetFolder);
        } else {
            perror("创建目录失败");
            return 1;
        }
    }

    // 初始化郑州变电站 (地址: 1)
    SubstationContext zhengzhou;
    strcpy(zhengzhou.name, "郑州变电站");
    zhengzhou.asduAddr = 1;
    zhengzhou.n_s = 0;
    zhengzhou.n_r = 0;

    printf("IEC 104 模拟程序启动: [郑州变电站]\n");
    printf("公共地址: %d\n", zhengzhou.asduAddr);
    printf("输出目录: %s\n\n", targetFolder);

    while (1) {
        SimulateStationLogic(&zhengzhou);
        
        printf("等待 5 秒...\n\n");
        SleepSeconds(5);
    }

    return 0;
}
