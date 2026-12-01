/*
 * FAEE E2 minimal host — independent Dart VM initialization (Route A)
 *
 * 目标（E2 PASS 标准）：
 *   不启动 LocalSend App、不依赖 LocalSend 进程，
 *   独立进程中 dlopen libflutter.so + libapp.so，
 *   调 Dart_Initialize（Dart 3.11.5 ABI，version=9）并期望返回 NULL（成功）。
 *
 * 地址来源：
 *   - VM API st_value：官方符号包 android-arm64-release/symbols.zip
 *     （engine rev 42d3d75a56efe1a2e9902f52dc8006099c45d937，与 APK 内
 *      libflutter.so Build ID 一致、函数体逐字节一致，见 e2_symbol_audit.json）
 *   - 四份工件 st_value：libapp.so 的 .dynsym（GLOBAL/DEFAULT，可直接用）
 *
 * 运行时地址公式（E2-B 已核实）：
 *   runtime_addr = load_bias + st_value
 *   其中 load_bias 通过 dl_iterate_phdr 的 dlpi_addr 求得。
 */

#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include "dart_api_3.11.5.h"

/* ------------------------------------------------------------------ */
/* 符号地址表（engine rev 42d3d75a… 的未剥离 libflutter.so .symtab）     */
/* 注意：这些是 LOCAL 符号，dlsym 找不到；只能经 load_bias 偏移调用。    */
/* ------------------------------------------------------------------ */
static const struct { const char* name; uintptr_t value; } VM_SYMS[] = {
    { "Dart_Initialize",           0x0a1a72c },
    { "Dart_CreateIsolateGroup",   0x0a1de38 },
    { "Dart_EnterIsolate",         0x0a1ebf8 },
    { "Dart_ExitIsolate",          0x0a1ed4c },
    { "Dart_ShutdownIsolate",      0x0a1e694 },
    { "Dart_Invoke",               0x0a2c430 },
    { "Dart_NewStringFromCString", 0x0a24634 },
    { "Dart_NewInteger",           0x0a232cc },
    { "Dart_NewBoolean",           0x0a24278 },
};
#define VM_SYMS_N (sizeof(VM_SYMS) / sizeof(VM_SYMS[0]))

/* libapp.so 的四份 AOT 工件（.dynsym st_value，p_vaddr == p_offset） */
static const struct { const char* name; uintptr_t value; } APP_SYMS[] = {
    { "_kDartVmSnapshotData",            0x340 },
    { "_kDartVmSnapshotInstructions",    0x6a0000 },
    { "_kDartIsolateSnapshotData",       0x4b40 },
    { "_kDartIsolateSnapshotInstructions", 0x6b6a40 },
};

/* Dart_Initialize 函数头 32 字节（取自符号版 libflutter.so，供运行时校验） */
static const uint8_t DART_INIT_FIRST32[32] = {
    0xfd, 0x7b, 0xba, 0xa9, 0xfc, 0x6f, 0x01, 0xa9,
    0xfa, 0x67, 0x02, 0xa9, 0xf8, 0x5f, 0x03, 0xa9,
    0xf6, 0x57, 0x04, 0xa9, 0xf4, 0x4f, 0x05, 0xa9,
    0xff, 0x43, 0x18, 0xd1, 0x5b, 0xd0, 0x3b, 0xd5,
};

/*
 * dart::Flags::initialized_（static bool，.bss，size=1）
 * Dart::DartInit 要求 Flags::Initialized()==true 才继续（dart.cc:313），
 * 而设置它的唯一入口 Flags::ProcessCommandLineFlags 被 LTO 内联消除
 * （Dart_SetVMFlags 同被消除）。此变量符号本身保留于 .symtab，
 * 写 1 等效于「已调用 Dart_SetVMFlags 且未传任何 flag」。
 * 副作用：跳过了 flags_ 数组的 qsort——只影响运行期 Flags::Lookup
 * （Dart_IsVMFlagSet/SetFlag），不影响 DartInit 从快照头读取 VM 全局 flag。
 */
static const uintptr_t FLAGS_INITIALIZED_ADDR = 0x0af70ec;

/* ------------------------------------------------------------------ */
/* load bias 求解：dl_iterate_phdr（E2-B 结论：load_bias = dlpi_addr）  */
/* ------------------------------------------------------------------ */
static uintptr_t g_bias_flutter = 0;
static uintptr_t g_bias_app = 0;

static int phdr_cb(struct dl_phdr_info* info, size_t size, void* data) {
    const char* n = info->dlpi_name ? info->dlpi_name : "";
    if (!g_bias_flutter && strstr(n, "libflutter.so")) g_bias_flutter = info->dlpi_addr;
    if (!g_bias_app && strstr(n, "libapp.so")) g_bias_app = info->dlpi_addr;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Dart_Initialize 需要的回调（E2 范围内给最小实现）                    */
/* ------------------------------------------------------------------ */
static bool entropy_source(uint8_t* buffer, intptr_t length) {
    for (intptr_t i = 0; i < length; i++) buffer[i] = (uint8_t)rand();
    return true;
}

typedef char* (*Dart_Initialize_fn)(Dart_InitializeParams*);

static void step(const char* msg) { printf("[E2] %s\n", msg); fflush(stdout); }
static void fail(const char* msg) { printf("[E2-FAIL] %s\n", msg); fflush(stdout); }

int main(int argc, char** argv) {
    const char* dir = (argc > 1) ? argv[1] : "/data/local/tmp/faee";
    char path[512];
    srand((unsigned)time(NULL));

    /* ---- 1. dlopen libflutter.so（VM 实现所在） ---- */
    snprintf(path, sizeof(path), "%s/libflutter.so", dir);
    step("dlopen libflutter.so ...");
    void* h_flutter = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h_flutter) {
        printf("[E2-FAIL] dlopen libflutter.so: %s\n", dlerror());
        return 1;
    }
    printf("[E2] libflutter.so loaded, handle=%p\n", h_flutter);

    /* ---- 2. dlopen libapp.so（AOT 快照 ELF，系统加载器按 PT_LOAD 映射） ---- */
    snprintf(path, sizeof(path), "%s/libapp.so", dir);
    step("dlopen libapp.so ...");
    void* h_app = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h_app) {
        printf("[E2-FAIL] dlopen libapp.so: %s\n", dlerror());
        return 1;
    }
    printf("[E2] libapp.so loaded, handle=%p\n", h_app);

    /* ---- 3. 求 load bias（dlpi_addr，不是 dlopen 句柄值） ---- */
    dl_iterate_phdr(phdr_cb, NULL);
    if (!g_bias_flutter || !g_bias_app) {
        fail("dl_iterate_phdr 未找到 libflutter.so / libapp.so 的 load bias");
        return 1;
    }
    printf("[E2] load_bias(libflutter)=0x%lx, load_bias(libapp)=0x%lx\n",
           (unsigned long)g_bias_flutter, (unsigned long)g_bias_app);

    /* ---- 4. 运行时校验：Dart_Initialize 前 32 字节应与符号版一致 ---- */
    const uint8_t* code = (const uint8_t*)(g_bias_flutter + VM_SYMS[0].value);
    printf("[E2] Dart_Initialize runtime addr = 0x%lx\n", (unsigned long)(uintptr_t)code);
    if (memcmp(code, DART_INIT_FIRST32, sizeof(DART_INIT_FIRST32)) != 0) {
        fail("Dart_Initialize 前 32 字节与符号版不符 —— 符号地址映射错误或版本不匹配");
        return 1;
    }
    step("Dart_Initialize 代码指纹校验通过");

    /* ---- 5. 构造 Dart_InitializeParams（3.11.5，version=9） ---- */
    Dart_InitializeParams params;
    memset(&params, 0, sizeof(params));
    params.version = DART_INITIALIZE_PARAMS_CURRENT_VERSION; /* 0x00000009 */
    params.vm_snapshot_data =
        (const uint8_t*)(g_bias_app + APP_SYMS[0].value);
    params.vm_snapshot_instructions =
        (const uint8_t*)(g_bias_app + APP_SYMS[1].value);
    params.create_group = NULL;          /* E2 不建 Isolate；E3 再补回调 */
    params.initialize_isolate = NULL;
    params.shutdown_isolate = NULL;
    params.cleanup_isolate = NULL;
    params.cleanup_group = NULL;
    params.thread_start = NULL;
    params.thread_exit = NULL;
    params.file_open = NULL;
    params.file_read = NULL;
    params.file_write = NULL;
    params.file_close = NULL;
    params.entropy_source = entropy_source;
    params.get_service_assets = NULL;
    params.start_kernel_isolate = false;
    params.code_observer = NULL;

    printf("[E2] params.version=0x%x\n", params.version);
    printf("[E2] vm_snapshot_data = 0x%lx (bias_app + 0x%lx)\n",
           (unsigned long)(uintptr_t)params.vm_snapshot_data,
           (unsigned long)APP_SYMS[0].value);
    printf("[E2] vm_snapshot_instructions = 0x%lx (bias_app + 0x%lx)\n",
           (unsigned long)(uintptr_t)params.vm_snapshot_instructions,
           (unsigned long)APP_SYMS[1].value);

    /* ---- 5.5 预置 Flags::initialized_（详见上方注释） ---- */
    uint8_t* flags_initialized =
        (uint8_t*)(g_bias_flutter + FLAGS_INITIALIZED_ADDR);
    printf("[E2] Flags::initialized_ @ 0x%lx 当前值=%d -> 置 1\n",
           (unsigned long)(uintptr_t)flags_initialized, *flags_initialized);
    *flags_initialized = 1;

    /* ---- 6. 调 Dart_Initialize ---- */
    Dart_Initialize_fn dart_initialize =
        (Dart_Initialize_fn)(g_bias_flutter + VM_SYMS[0].value);
    step("calling Dart_Initialize ...");
    char* err = dart_initialize(&params);
    if (err == NULL) {
        printf("\n[E2-PASS] Dart_Initialize 返回 NULL —— VM 初始化成功\n");
        printf("[E2] VM 现在持有 LocalSend 的 VM 快照（数据+指令）。\n");
        printf("[E2] E3（Isolate 创建与 runnable）为下一阶段，宿主先不退出 VM。\n");
        return 0;
    } else {
        printf("\n[E2-FAIL] Dart_Initialize 返回错误：%s\n", err);
        return 1;
    }
}
