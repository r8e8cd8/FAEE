/*
 * FAEE E3 minimal host — create an AOT isolate and reach runnable (Route A)
 *
 * 目标（E3 PASS 标准，据实验记录收紧）：
 *   在 E2 已 PASS 的独立 Dart VM 之上，用 libapp.so 的 Isolate Snapshot
 *   创建 root isolate，进入 isolate scope，达到 runnable 状态。
 *   「CreateIsolateGroup 返回非空」不算 PASS —— 必须确认 isolate 可进入、
 *   可 EnterScope、Dart_IsolateMakeRunnable 返回 NULL。
 *
 * 关键机制（E3-1/E3-2 静态核查结论，2026-12-01）：
 *   1. Dart_CreateIsolateGroup 内部直接 CreateIsolate → InitializeIsolateGroup/
 *      InitializeIsolate，主动路径不触发 create_group / initialize_isolate 回调
 *      （后两者只在 VM spawn / group 内建子 isolate 时触发）→ 本宿主可置 NULL。
 *   2. file_* 回调 dart_api.h:769 明确可 NULL；shutdown/cleanup/thread_exit 为
 *      资源清理，VM 生命周期 = 进程生命周期时可置 NULL。
 *   3. Dart_IsolateMakeRunnable 要求「当前无 current isolate」：
 *      序列 = 设置 → Dart_ExitIsolate → MakeRunnable → Dart_EnterIsolate。
 *   4. Dart_SetLibraryTagHandler / Dart_IsolateFlagsInitialize 等被 LTO 消除，
 *      .symtab 无独立符号 → 不调用；AOT snapshot 理论不需要 tag handler（待真机验证）。
 *
 * 本轮范围：编写 + 交叉编译验证。**不在真机运行**（按用户 2026-12-01 决定）。
 *
 * 地址来源：engine rev 42d3d75a… 未剥离 libflutter.so .symtab（见
 *   extract/e3_symbol_audit.json / e2_symbol_audit.json，Build ID 一致 + 函数体逐字节一致）。
 * 运行时地址 = load_bias + st_value，load_bias 经 dl_iterate_phdr 求得。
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
/* VM API 符号表（LOCAL 符号，dlsym 找不到，只能 load_bias + st_value）  */
/* ------------------------------------------------------------------ */
static const struct { const char* name; uintptr_t value; } VM_SYMS[] = {
    /* E2 已有 */
    { "Dart_Initialize",              0x0a1a72c },
    { "Dart_CreateIsolateGroup",      0x0a1de38 },
    { "Dart_EnterIsolate",            0x0a1ebf8 },
    { "Dart_ExitIsolate",             0x0a1ed4c },
    { "Dart_ShutdownIsolate",         0x0a1e694 },
    { "Dart_Invoke",                  0x0a2c430 },
    { "Dart_NewStringFromCString",    0x0a24634 },
    { "Dart_NewInteger",              0x0a232cc },
    { "Dart_NewBoolean",              0x0a24278 },
    /* E3 新增（e3_symbol_audit.json 确认存在） */
    { "Dart_CurrentIsolate",          0x0a1eacc },
    { "Dart_EnterScope",              0x0a2057c },
    { "Dart_ExitScope",               0x0a207dc },
    { "Dart_IsolateMakeRunnable",     0x0a1ee60 },
    { "Dart_GetError",                0x0a16948 },
    { "Dart_IsError",                 0x0a15e7c },
    { "Dart_LookupLibrary",           0x0a3212c },
};
enum {
    I_INIT = 0, I_CREATE_ISO, I_ENTER_ISO, I_EXIT_ISO, I_SHUTDOWN_ISO,
    I_INVOKE, I_NEWSTR, I_NEWINT, I_NEWBOOL,
    I_CUR_ISO, I_ENTER_SCOPE, I_EXIT_SCOPE, I_MAKE_RUNNABLE,
    I_GET_ERROR, I_IS_ERROR, I_LOOKUP_LIB,
};
#define VM_SYMS_N (sizeof(VM_SYMS) / sizeof(VM_SYMS[0]))

/* libapp.so 四份 AOT 工件（.dynsym st_value） */
static const struct { const char* name; uintptr_t value; } APP_SYMS[] = {
    { "_kDartVmSnapshotData",              0x340 },
    { "_kDartVmSnapshotInstructions",      0x6a0000 },
    { "_kDartIsolateSnapshotData",         0x4b40 },
    { "_kDartIsolateSnapshotInstructions", 0x6b6a40 },
};
enum { A_VM_DATA = 0, A_VM_INSTR, A_ISO_DATA, A_ISO_INSTR };

/* Dart_Initialize 函数头 32 字节（E2 已实证的指纹，复用） */
static const uint8_t DART_INIT_FIRST32[32] = {
    0xfd, 0x7b, 0xba, 0xa9, 0xfc, 0x6f, 0x01, 0xa9,
    0xfa, 0x67, 0x02, 0xa9, 0xf8, 0x5f, 0x03, 0xa9,
    0xf6, 0x57, 0x04, 0xa9, 0xf4, 0x4f, 0x05, 0xa9,
    0xff, 0x43, 0x18, 0xd1, 0x5b, 0xd0, 0x3b, 0xd5,
};

/* dart::Flags::initialized_（.bss，1B）—— E2 已实证的补丁 */
static const uintptr_t FLAGS_INITIALIZED_ADDR = 0x0af70ec;

/* ------------------------------------------------------------------ */
/* load bias                                                          */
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
/* 函数指针类型                                                        */
/* ------------------------------------------------------------------ */
typedef char*  (*Dart_Initialize_fn)(Dart_InitializeParams*);
typedef Dart_Isolate (*Dart_CreateIsolateGroup_fn)(
    const char*, const char*, const uint8_t*, const uint8_t*,
    Dart_IsolateFlags*, void*, void*, char**);
typedef Dart_Isolate (*Dart_CurrentIsolate_fn)(void);
typedef void       (*Dart_EnterIsolate_fn)(Dart_Isolate);
typedef void       (*Dart_ExitIsolate_fn)(void);
typedef void       (*Dart_EnterScope_fn)(void);
typedef void       (*Dart_ExitScope_fn)(void);
typedef char*      (*Dart_IsolateMakeRunnable_fn)(Dart_Isolate);
typedef const char* (*Dart_GetError_fn)(Dart_Handle);
typedef bool       (*Dart_IsError_fn)(Dart_Handle);
typedef Dart_Handle (*Dart_LookupLibrary_fn)(Dart_Handle);

static void* g_fn[VM_SYMS_N]; /* 解析后的函数指针 */

static void step(const char* msg) { printf("[E3] %s\n", msg); fflush(stdout); }
static void fail(const char* msg) { printf("[E3-FAIL] %s\n", msg); fflush(stdout); }

static bool entropy_source(uint8_t* buffer, intptr_t length) {
    for (intptr_t i = 0; i < length; i++) buffer[i] = (uint8_t)rand();
    return true;
}

#define FN(i, T) ((T)g_fn[i])

int main(int argc, char** argv) {
    const char* dir = (argc > 1) ? argv[1] : "/data/local/tmp/faee";
    char path[512];
    srand((unsigned)time(NULL));

    /* ---- 1. dlopen 两个库 ---- */
    snprintf(path, sizeof(path), "%s/libflutter.so", dir);
    step("dlopen libflutter.so ...");
    void* h_flutter = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h_flutter) { printf("[E3-FAIL] dlopen libflutter.so: %s\n", dlerror()); return 1; }

    snprintf(path, sizeof(path), "%s/libapp.so", dir);
    step("dlopen libapp.so ...");
    void* h_app = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h_app) { printf("[E3-FAIL] dlopen libapp.so: %s\n", dlerror()); return 1; }

    /* ---- 2. load bias ---- */
    dl_iterate_phdr(phdr_cb, NULL);
    if (!g_bias_flutter || !g_bias_app) {
        fail("dl_iterate_phdr 未找到 load bias"); return 1;
    }
    printf("[E3] load_bias(flutter)=0x%lx load_bias(app)=0x%lx\n",
           (unsigned long)g_bias_flutter, (unsigned long)g_bias_app);

    /* ---- 3. 解析所有函数指针 ---- */
    for (int i = 0; i < VM_SYMS_N; i++) {
        g_fn[i] = (void*)(g_bias_flutter + VM_SYMS[i].value);
    }

    /* ---- 4. E2 指纹校验 ---- */
    if (memcmp((const void*)g_fn[I_INIT], DART_INIT_FIRST32, sizeof(DART_INIT_FIRST32)) != 0) {
        fail("Dart_Initialize 指纹不符 —— 符号地址/版本不匹配"); return 1;
    }
    step("Dart_Initialize 代码指纹校验通过");

    /* ---- 5. Flags 补丁 ---- */
    uint8_t* flags_init = (uint8_t*)(g_bias_flutter + FLAGS_INITIALIZED_ADDR);
    printf("[E3] Flags::initialized_ 当前=%d -> 置 1\n", *flags_init);
    *flags_init = 1;

    /* ---- 6. Dart_Initialize（同 E2） ---- */
    Dart_InitializeParams params;
    memset(&params, 0, sizeof(params));
    params.version = DART_INITIALIZE_PARAMS_CURRENT_VERSION;
    params.vm_snapshot_data = (const uint8_t*)(g_bias_app + APP_SYMS[A_VM_DATA].value);
    params.vm_snapshot_instructions = (const uint8_t*)(g_bias_app + APP_SYMS[A_VM_INSTR].value);
    /* E3-2 结论：主动路径不触发这些回调，全部 NULL */
    params.create_group = NULL;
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

    step("calling Dart_Initialize ...");
    char* err = FN(I_INIT, Dart_Initialize_fn)(&params);
    if (err != NULL) { printf("[E3-FAIL] Dart_Initialize: %s\n", err); return 1; }
    step("Dart_Initialize 返回 NULL（VM 初始化成功）");

    /* ---- 7. 前置检查：当前应无 isolate ---- */
    Dart_Isolate cur = FN(I_CUR_ISO, Dart_CurrentIsolate_fn)();
    printf("[E3] Dart_CurrentIsolate before create = %p\n", (void*)cur);
    if (cur != NULL) { fail("创建前已有 current isolate"); return 1; }

    /* ---- 8. Dart_CreateIsolateGroup ---- */
    char* iso_err = NULL;
    step("calling Dart_CreateIsolateGroup ...");
    Dart_Isolate iso = FN(I_CREATE_ISO, Dart_CreateIsolateGroup_fn)(
        "file:///main.dart",          /* script_uri（advisory，调试用） */
        "faee-main",                  /* name */
        (const uint8_t*)(g_bias_app + APP_SYMS[A_ISO_DATA].value),
        (const uint8_t*)(g_bias_app + APP_SYMS[A_ISO_INSTR].value),
        NULL,                         /* flags = 默认（VM 内部 FlagsInitialize） */
        NULL,                         /* isolate_group_data */
        NULL,                         /* isolate_data */
        &iso_err);
    if (iso == NULL) {
        printf("[E3-FAIL] Dart_CreateIsolateGroup 返回 NULL: %s\n",
               iso_err ? iso_err : "(no error string)");
        return 1;
    }
    printf("[E3] Dart_CreateIsolateGroup 返回 isolate=%p\n", (void*)iso);
    /* 新 isolate 自动成为 current isolate */
    cur = FN(I_CUR_ISO, Dart_CurrentIsolate_fn)();
    printf("[E3] Dart_CurrentIsolate after create = %p %s\n", (void*)cur,
           (cur == iso) ? "(== iso, OK)" : "(!= iso, 异常)");
    if (cur != iso) { fail("创建后 current isolate 不等于返回的 isolate"); return 1; }

    /* ---- 9. 进入 scope，做必要设置 ---- */
    step("Dart_EnterScope ...");
    FN(I_ENTER_SCOPE, Dart_EnterScope_fn)();
    printf("[E3] in scope, Dart_CurrentIsolate = %p\n",
           (void*)FN(I_CUR_ISO, Dart_CurrentIsolate_fn)());

    /* E3-4 探测点：LibraryTagHandler 被消除，不设置。
       先用 Dart_LookupLibrary("dart:core") 探测 AOT 元数据是否可读。
       dart:core 的 URL handle 需从字符串构造 —— 这里用 CString 构造 API 不存在于
       符号表？Dart_NewStringFromCString 存在，但查库需 Dart_StringTo... 简化：
       本轮仅做 runnable，元数据探测留给 E3-5（用户已选「先写宿主不跑真机」）。 */
    step("scope 内：跳过 LibraryTagHandler（被 LTO 消除，AOT 路径不需要）");

    FN(I_EXIT_SCOPE, Dart_ExitScope_fn)();
    step("Dart_ExitScope 完成");

    /* ---- 10. MakeRunnable：要求无 current isolate ---- */
    step("Dart_ExitIsolate before MakeRunnable ...");
    FN(I_EXIT_ISO, Dart_ExitIsolate_fn)();
    cur = FN(I_CUR_ISO, Dart_CurrentIsolate_fn)();
    printf("[E3] Dart_CurrentIsolate after ExitIsolate = %p\n", (void*)cur);
    if (cur != NULL) { fail("ExitIsolate 后 current 应为空"); return 1; }

    step("calling Dart_IsolateMakeRunnable ...");
    char* run_err = FN(I_MAKE_RUNNABLE, Dart_IsolateMakeRunnable_fn)(iso);
    if (run_err != NULL) {
        printf("[E3-FAIL] Dart_IsolateMakeRunnable: %s\n", run_err);
        /* 失败后按 Engine 做法恢复 isolate */
        FN(I_ENTER_ISO, Dart_EnterIsolate_fn)(iso);
        return 1;
    }
    step("Dart_IsolateMakeRunnable 返回 NULL（成功）");

    /* ---- 11. 恢复 isolate，确认 runnable 后可进入/建 scope ---- */
    FN(I_ENTER_ISO, Dart_EnterIsolate_fn)(iso);
    cur = FN(I_CUR_ISO, Dart_CurrentIsolate_fn)();
    printf("[E3] Dart_CurrentIsolate after re-enter = %p %s\n", (void*)cur,
           (cur == iso) ? "(== iso, OK)" : "(异常)");
    if (cur != iso) { fail("MakeRunnable 后无法重新进入 isolate"); return 1; }

    FN(I_ENTER_SCOPE, Dart_EnterScope_fn)();
    cur = FN(I_CUR_ISO, Dart_CurrentIsolate_fn)();
    printf("[E3] post-runnable in scope, current = %p\n", (void*)cur);
    FN(I_EXIT_SCOPE, Dart_ExitScope_fn)();

    printf("\n[E3-PASS-CANDIDATE] CreateIsolateGroup 非空 + MakeRunnable 返回 NULL "
           "+ runnable 后可 EnterIsolate/EnterScope。\n");
    printf("[E3] 注意：本轮仅编译验证，未在真机运行；PASS 需真机复现 + E3-5 元数据确认。\n");

    /* ---- 12. 退出：VM 生命周期 = 进程生命周期，进程退出即释放。
       显式 shutdown 需先 Dart_EnterIsolate(iso) 再 Dart_ShutdownIsolate()，
       本轮不做（与 E2 一致，避免 cleanup 回调缺失引发的不确定性）。 ---- */
    FN(I_EXIT_ISO, Dart_ExitIsolate_fn)();
    return 0;
}
