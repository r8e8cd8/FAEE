/*
 * FAEE P0 — 统一宿主（E3-4 runnable + E3-5 元数据 + E4 主动调用）
 *
 * 用法: faee_host <lib_dir> <stage>
 *   <lib_dir> : 含 libflutter.so / libapp.so 的目录（默认 /data/local/tmp/faee）
 *   <stage>   : e3  = Initialize → CreateIsolate → runnable → 元数据探测
 *               e4  = 在 e3 基础上，Dart_Invoke 调用 dart:core 纯函数验证执行链
 *
 * 全部 API 经 load_bias + st_value 静态定位（LOCAL 符号，不能 dlsym）。
 * 地址来源：engine rev 42d3d75a… 未剥离 libflutter.so .symtab
 *   （extract/e3_all_dart_apis.json / e3_symbol_audit.json，Build ID 一致 + 函数体逐字节一致）。
 *
 * E3-5 元数据策略（原枚举 API 被 LTO 消除，改用仍存在的 API）：
 *   Dart_RootLibrary → Dart_LibraryUrl → Dart_StringToCString 读 URL；
 *   Dart_LookupLibrary("dart:core") 验证按名查库；Dart_GetClass 探测类。
 * E4 策略：
 *   Dart_Invoke(target=library, name, argc, args) 调顶层纯函数。
 *   因无法枚举业务函数名，先用 dart:core 的标准顶层函数证明 Invoke 机制可用，
 *   再以「函数名可配置」方式预留业务函数调用入口（argv[3] 可选）。
 *
 * 本轮：编写 + 交叉编译验证，不在真机运行（用户 2026-12-01 决定）。
 */

#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>

#include "dart_api_3.11.5.h"

/* ---------------- VM API 符号表（load_bias + st_value） ---------------- */
static const struct { const char* name; uintptr_t value; } VM_SYMS[] = {
    { "Dart_Initialize",            0x0a1a72c },
    { "Dart_CreateIsolateGroup",    0x0a1de38 },
    { "Dart_CurrentIsolate",        0x0a1eacc },
    { "Dart_EnterIsolate",          0x0a1ebf8 },
    { "Dart_ExitIsolate",           0x0a1ed4c },
    { "Dart_ShutdownIsolate",       0x0a1e694 },
    { "Dart_EnterScope",            0x0a2057c },
    { "Dart_ExitScope",             0x0a207dc },
    { "Dart_IsolateMakeRunnable",   0x0a1ee60 },
    { "Dart_Invoke",                0x0a2c430 },
    { "Dart_LookupLibrary",         0x0a3212c },
    { "Dart_RootLibrary",           0x0a308a8 },
    { "Dart_LibraryUrl",            0x0a31cf8 },
    { "Dart_GetClass",              0x0a30b98 },
    { "Dart_NewStringFromCString",  0x0a24634 },
    { "Dart_NewInteger",            0x0a232cc },
    { "Dart_NewBoolean",            0x0a24278 },
    { "Dart_StringToCString",       0x0a24fac },
    { "Dart_IntegerToInt64",        0x0a23b50 },
    { "Dart_BooleanValue",          0x0a242fc },
    { "Dart_IsError",               0x0a15e7c },
    { "Dart_GetError",              0x0a16948 },
    { "Dart_IsNull",                0x0a20ae0 },
    { "Dart_IsString",              0x0a2168c },
    { "Dart_IsInteger",             0x0a212b0 },
};
enum {
    S_INIT=0, S_CREATE_ISO, S_CUR_ISO, S_ENTER_ISO, S_EXIT_ISO, S_SHUTDOWN_ISO,
    S_ENTER_SCOPE, S_EXIT_SCOPE, S_MAKE_RUNNABLE, S_INVOKE, S_LOOKUP_LIB,
    S_ROOT_LIB, S_LIB_URL, S_GET_CLASS, S_NEWSTR, S_NEWINT, S_NEWBOOL,
    S_STR_TO_CSTR, S_INT_TO_I64, S_BOOL_VALUE, S_IS_ERROR, S_GET_ERROR,
    S_IS_NULL, S_IS_STRING, S_IS_INTEGER,
};
#define VM_SYMS_N (sizeof(VM_SYMS)/sizeof(VM_SYMS[0]))

static const struct { const char* name; uintptr_t value; } APP_SYMS[] = {
    { "_kDartVmSnapshotData",               0x340 },
    { "_kDartVmSnapshotInstructions",       0x6a0000 },
    { "_kDartIsolateSnapshotData",          0x4b40 },
    { "_kDartIsolateSnapshotInstructions",  0x6b6a40 },
};
enum { A_VM_DATA=0, A_VM_INSTR, A_ISO_DATA, A_ISO_INSTR };

static const uint8_t DART_INIT_FIRST32[32] = {
    0xfd,0x7b,0xba,0xa9,0xfc,0x6f,0x01,0xa9,
    0xfa,0x67,0x02,0xa9,0xf8,0x5f,0x03,0xa9,
    0xf6,0x57,0x04,0xa9,0xf4,0x4f,0x05,0xa9,
    0xff,0x43,0x18,0xd1,0x5b,0xd0,0x3b,0xd5,
};
static const uintptr_t FLAGS_INITIALIZED_ADDR = 0x0af70ec;

static uintptr_t g_bias_flutter=0, g_bias_app=0;
static void* g_fn[VM_SYMS_N];

static int phdr_cb(struct dl_phdr_info* info, size_t size, void* data) {
    const char* n = info->dlpi_name ? info->dlpi_name : "";
    if (!g_bias_flutter && strstr(n,"libflutter.so")) g_bias_flutter=info->dlpi_addr;
    if (!g_bias_app && strstr(n,"libapp.so")) g_bias_app=info->dlpi_addr;
    return 0;
}

typedef char* (*Dart_Initialize_fn)(Dart_InitializeParams*);
typedef Dart_Isolate (*Dart_CreateIsolateGroup_fn)(const char*,const char*,const uint8_t*,const uint8_t*,Dart_IsolateFlags*,void*,void*,char**);
typedef Dart_Isolate (*Dart_CurrentIsolate_fn)(void);
typedef void (*Dart_EnterIsolate_fn)(Dart_Isolate);
typedef void (*Dart_ExitIsolate_fn)(void);
typedef void (*Dart_EnterScope_fn)(void);
typedef void (*Dart_ExitScope_fn)(void);
typedef char* (*Dart_MakeRunnable_fn)(Dart_Isolate);
typedef Dart_Handle (*Dart_Invoke_fn)(Dart_Handle,Dart_Handle,int,Dart_Handle*);
typedef Dart_Handle (*Dart_HandleFn)(void);
typedef Dart_Handle (*Dart_LookupLibrary_fn)(Dart_Handle);
typedef Dart_Handle (*Dart_GetClass_fn)(Dart_Handle,Dart_Handle);
typedef Dart_Handle (*Dart_NewStr_fn)(const char*);
typedef Dart_Handle (*Dart_NewInt_fn)(int64_t);
typedef Dart_Handle (*Dart_NewBool_fn)(bool);
typedef Dart_Handle (*Dart_StrToC_fn)(Dart_Handle,const char**);
typedef Dart_Handle (*Dart_IntToI64_fn)(Dart_Handle,int64_t*);
typedef Dart_Handle (*Dart_BoolValue_fn)(Dart_Handle,bool*);
typedef bool (*Dart_IsError_fn)(Dart_Handle);
typedef const char* (*Dart_GetError_fn)(Dart_Handle);
typedef bool (*Dart_IsX_fn)(Dart_Handle);
typedef Dart_Handle (*Dart_Unary_fn)(Dart_Handle);

#define FN(i,T) ((T)g_fn[i])
static void step(const char* s){printf("[FAEE] %s\n",s);fflush(stdout);}
static void fail(const char* s){printf("[FAEE-FAIL] %s\n",s);fflush(stdout);}
static bool entropy(uint8_t* b,intptr_t n){for(intptr_t i=0;i<n;i++)b[i]=(uint8_t)rand();return true;}

/* ================= E4 诊断：内存取证 + SIGSEGV 现场捕获 =================
 * 背景：E4 Dart_Invoke 在 VM 栈帧遍历/LookupDartCode(ReversePc) 处 SIGSEGV。
 * 两条崩溃路径（identical / no-such-function）都收敛到 PC→Code 反查数据损坏。
 * UntaggedInstructionsTable 布局（vm_raw_object.h:2435）：
 *   +0  tags(header, 8B)  +8  code_objects_(压缩4B)  +16 length_(8B)
 *   +24 rodata_(裸指针8B) +32 start_pc_(8B)          +40 end_pc_(8B)
 * rodata_ 指向 OneByteString 的 Data{...DataEntry[]}（PC/栈图偏移表）。
 * 诊断思路：不依赖任何内部符号，扫 /proc/self/maps 可写内存，
 *   按 {length_, rodata_, start_pc_, end_pc_} 特征定位 InstructionsTable，
 *   按 image 基址特征定位 IsolateGroup/ImageReader，dump 实际内容。
 */
static uintptr_t g_vm_data, g_vm_instr, g_iso_data, g_iso_instr;
static uintptr_t g_vm_instr_sz, g_iso_instr_sz;

struct region { uintptr_t start, end; bool w; };
static struct region g_regs[1024];
static int g_nregs = 0;

static bool in_range(uintptr_t p, uintptr_t base, uintptr_t sz) {
    return p >= base && p < base + sz;
}
static bool is_readable(uintptr_t p) {
    for (int i = 0; i < g_nregs; i++)
        if (p >= g_regs[i].start && p < g_regs[i].end) return true;
    return false;
}

static void dump_mem(const char* label, uintptr_t addr, int len) {
    if (!addr || !is_readable(addr) || !is_readable(addr + len - 1)) {
        printf("[DIAG] %s @0x%lx: <不可读>\n", label, (unsigned long)addr);
        return;
    }
    for (int off = 0; off < len; off += 16) {
        uint64_t* q = (uint64_t*)(addr + off);
        printf("[DIAG] %s @0x%lx+%02x: %016lx %016lx\n", label,
               (unsigned long)addr, off, (unsigned long)q[0], (unsigned long)q[1]);
    }
}

static void scan_memory(void) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) { printf("[DIAG] maps 打开失败\n"); return; }
    char line[512];
    while (fgets(line, sizeof(line), f) && g_nregs < 1024) {
        uintptr_t s, e; char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &s, &e, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        g_regs[g_nregs].start = s;
        g_regs[g_nregs].end = e;
        g_regs[g_nregs].w = (perms[1] == 'w');
        g_nregs++;
    }
    fclose(f);
    printf("[DIAG] 可读区域 %d 个\n", g_nregs);

    int n_it = 0, n_vm_it = 0;
    int n_hits[4] = {0,0,0,0};
    static const char* base_names[4] = {"VM_DATA","VM_INSTR","ISO_DATA","ISO_INSTR"};
    uintptr_t bases[4] = {g_vm_data, g_vm_instr, g_iso_data, g_iso_instr};

    for (int r = 0; r < g_nregs; r++) {
        if (!g_regs[r].w) continue;
        uintptr_t s = g_regs[r].start, e = g_regs[r].end;
        if (e - s > 512u * 1024 * 1024) continue;
        for (uintptr_t p = (s + 7) & ~(uintptr_t)7; p + 48 <= e; p += 8) {
            uint64_t* q = (uint64_t*)p;
            /* InstructionsTable 特征: length_ | rodata_ | start_pc_ | end_pc_ */
            if (q[0] > 0 && q[0] < 0x400000 &&
                in_range(q[2], g_iso_instr, g_iso_instr_sz) &&
                in_range(q[3], g_iso_instr, g_iso_instr_sz) && q[3] >= q[2]) {
                if (n_it++ < 6) {
                    printf("[DIAG] === ISO InstructionsTable 候选 @0x%lx (obj=%p) ===\n",
                           (unsigned long)p, (void*)(p - 16));
                    printf("[DIAG]   length_=%lu rodata_=0x%lx start_pc_=0x%lx end_pc_=0x%lx\n",
                           (unsigned long)q[0], (unsigned long)q[1],
                           (unsigned long)q[2], (unsigned long)q[3]);
                    dump_mem("IT.raw", p - 16, 48);
                    if (q[1] && is_readable(q[1]) && is_readable(q[1] + 16)) {
                        uint32_t* d = (uint32_t*)q[1];
                        printf("[DIAG]   rodata Data: canon_off=%u len=%u first_code=%u pad=%u\n",
                               d[0], d[1], d[2], d[3]);
                        uint32_t* ent = (uint32_t*)(q[1] + 16);
                        printf("[DIAG]   entries[0..3]: pc=%u/%u/%u/%u\n",
                               ent[0], ent[2], ent[4], ent[6]);
                    } else {
                        printf("[DIAG]   rodata_=0x%lx 不可读! <<< 崩溃根源候选\n",
                               (unsigned long)q[1]);
                    }
                }
            }
            if (q[0] > 0 && q[0] < 0x400000 &&
                in_range(q[2], g_vm_instr, g_vm_instr_sz) &&
                in_range(q[3], g_vm_instr, g_vm_instr_sz) && q[3] >= q[2]) {
                if (n_vm_it++ < 3) {
                    printf("[DIAG] === VM InstructionsTable 候选 @0x%lx ===\n", (unsigned long)p);
                    printf("[DIAG]   length_=%lu rodata_=0x%lx start_pc_=0x%lx end_pc_=0x%lx\n",
                           (unsigned long)q[0], (unsigned long)q[1],
                           (unsigned long)q[2], (unsigned long)q[3]);
                }
            }
            /* image 基址特征（IsolateGroup / ImageReader 成员） */
            for (int b = 0; b < 4; b++) {
                if (q[0] == bases[b] && n_hits[b] < 4) {
                    n_hits[b]++;
                    printf("[DIAG] %s 指针 @0x%lx:\n", base_names[b], (unsigned long)p);
                    dump_mem("  ctx", p - 32, 80);
                }
            }
        }
    }
    printf("[DIAG] 扫描完成: ISO表=%d VM表=%d VM_DATA=%d VM_INSTR=%d ISO_DATA=%d ISO_INSTR=%d\n",
           n_it, n_vm_it, n_hits[0], n_hits[1], n_hits[2], n_hits[3]);
}

/* SIGSEGV 现场：打印全部寄存器 + 关键内存 */
static void segv_handler(int sig, siginfo_t* si, void* uc) {
    ucontext_t* c = (ucontext_t*)uc;
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
        "[SEGV] addr=0x%lx pc=0x%lx sp=0x%lx lr=x30=0x%lx\n",
        (unsigned long)(uintptr_t)si->si_addr,
        (unsigned long)c->uc_mcontext.pc, (unsigned long)c->uc_mcontext.sp,
        (unsigned long)c->uc_mcontext.regs[30]);
    write(1, buf, n);
    for (int i = 0; i < 28; i += 3) {
        n = snprintf(buf, sizeof(buf), "[SEGV] x%d=0x%lx x%d=0x%lx x%d=0x%lx\n",
            i, (unsigned long)c->uc_mcontext.regs[i],
            i + 1, (unsigned long)c->uc_mcontext.regs[i + 1],
            i + 2, (unsigned long)c->uc_mcontext.regs[i + 2]);
        write(1, buf, n);
    }
    /* x26 = Dart Thread 寄存器（VM 以 -ffixed-x26 编译，C++ 帧中保留） */
    uintptr_t thr = c->uc_mcontext.regs[26];
    n = snprintf(buf, sizeof(buf), "[SEGV] Thread(x26)=0x%lx heapbase guess: [0x50]=0x%lx [0x58]=0x%lx\n",
        (unsigned long)thr, *(unsigned long*)(thr + 0x50), *(unsigned long*)(thr + 0x58));
    write(1, buf, n);
    dump_mem("[SEGV] Thread.raw", thr, 64);
    dump_mem("[SEGV] fault-ctx", (uintptr_t)si->si_addr & ~(uintptr_t)0xf, 32);
    n = snprintf(buf, sizeof(buf), "[SEGV] exit\n");
    write(1, buf, n);
    _exit(88);
}
/* ================= 诊断段结束 ================= */

/* 打印一个 Dart_Handle 的诊断信息（利用仍存在的 API） */
static void dump_handle(const char* label, Dart_Handle h) {
    if (FN(S_IS_ERROR, Dart_IsError_fn)(h)) {
        printf("[FAEE] %s = ERROR: %s\n", label, FN(S_GET_ERROR, Dart_GetError_fn)(h));
    } else if (FN(S_IS_NULL, Dart_IsX_fn)(h)) {
        printf("[FAEE] %s = null\n", label);
    } else if (FN(S_IS_STRING, Dart_IsX_fn)(h)) {
        const char* c = NULL;
        Dart_Handle r = FN(S_STR_TO_CSTR, Dart_StrToC_fn)(h, &c);
        printf("[FAEE] %s = string: \"%s\" (conv %s)\n", label, c ? c : "?",
               FN(S_IS_ERROR, Dart_IsError_fn)(r) ? "ERR" : "ok");
    } else if (FN(S_IS_INTEGER, Dart_IsX_fn)(h)) {
        int64_t v = 0;
        Dart_Handle r = FN(S_INT_TO_I64, Dart_IntToI64_fn)(h, &v);
        printf("[FAEE] %s = integer: %lld (conv %s)\n", label, (long long)v,
               FN(S_IS_ERROR, Dart_IsError_fn)(r) ? "ERR" : "ok");
    } else {
        bool bv = false;
        Dart_Handle r = FN(S_BOOL_VALUE, Dart_BoolValue_fn)(h, &bv);
        if (!FN(S_IS_ERROR, Dart_IsError_fn)(r)) {
            printf("[FAEE] %s = boolean: %s\n", label, bv ? "true" : "false");
        } else {
            printf("[FAEE] %s = <non-null handle, type not classified>\n", label);
        }
    }
    fflush(stdout);
}

int main(int argc, char** argv) {
    const char* dir = (argc > 1) ? argv[1] : "/data/local/tmp/faee";
    const char* stage = (argc > 2) ? argv[2] : "e3";
    char path[512];
    srand((unsigned)time(NULL));

    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    printf("[FAEE] stage=%s dir=%s\n", stage, dir);

    /* ---- dlopen ---- */
    snprintf(path,sizeof(path),"%s/libflutter.so",dir);
    if (!dlopen(path,RTLD_NOW|RTLD_LOCAL)) { printf("[FAEE-FAIL] dlopen libflutter.so: %s\n",dlerror()); return 1; }
    snprintf(path,sizeof(path),"%s/libapp.so",dir);
    if (!dlopen(path,RTLD_NOW|RTLD_LOCAL)) { printf("[FAEE-FAIL] dlopen libapp.so: %s\n",dlerror()); return 1; }
    step("dlopen libflutter.so + libapp.so OK");

    dl_iterate_phdr(phdr_cb,NULL);
    if (!g_bias_flutter||!g_bias_app){fail("load bias 未找到");return 1;}
    printf("[FAEE] bias(flutter)=0x%lx bias(app)=0x%lx\n",(unsigned long)g_bias_flutter,(unsigned long)g_bias_app);
    g_vm_data  = g_bias_app + APP_SYMS[A_VM_DATA].value;
    g_vm_instr = g_bias_app + APP_SYMS[A_VM_INSTR].value;
    g_iso_data = g_bias_app + APP_SYMS[A_ISO_DATA].value;
    g_iso_instr= g_bias_app + APP_SYMS[A_ISO_INSTR].value;
    g_vm_instr_sz  = 0x16a20;   /* E1: VM Instr header w0 */
    g_iso_instr_sz = 0x767070;  /* E1: ISO Instr header w0 */

    for (int i=0;i<VM_SYMS_N;i++) g_fn[i]=(void*)(g_bias_flutter+VM_SYMS[i].value);

    if (memcmp(g_fn[S_INIT],DART_INIT_FIRST32,32)!=0){fail("Dart_Initialize 指纹不符");return 1;}
    step("Dart_Initialize 指纹校验通过");

    /* ---- Flags 补丁 ---- */
    uint8_t* fi=(uint8_t*)(g_bias_flutter+FLAGS_INITIALIZED_ADDR);
    printf("[FAEE] Flags::initialized_ %d -> 1\n",*fi);
    *fi=1;

    /* ---- Dart_Initialize ---- */
    Dart_InitializeParams p; memset(&p,0,sizeof(p));
    p.version=DART_INITIALIZE_PARAMS_CURRENT_VERSION;
    p.vm_snapshot_data=(const uint8_t*)(g_bias_app+APP_SYMS[A_VM_DATA].value);
    p.vm_snapshot_instructions=(const uint8_t*)(g_bias_app+APP_SYMS[A_VM_INSTR].value);
    p.entropy_source=entropy;
    /* 其余回调全 NULL（E3-2 结论） */
    step("Dart_Initialize ...");
    char* err=FN(S_INIT,Dart_Initialize_fn)(&p);
    if(err){printf("[FAEE-FAIL] Dart_Initialize: %s\n",err);return 1;}
    step("Dart_Initialize 返回 NULL");

    /* ---- 创建 isolate ---- */
    Dart_Isolate cur=FN(S_CUR_ISO,Dart_CurrentIsolate_fn)();
    if(cur!=NULL){fail("创建前 current 非空");return 1;}
    char* ierr=NULL;
    step("Dart_CreateIsolateGroup ...");
    Dart_Isolate iso=FN(S_CREATE_ISO,Dart_CreateIsolateGroup_fn)(
        "file:///main.dart","faee-main",
        (const uint8_t*)(g_bias_app+APP_SYMS[A_ISO_DATA].value),
        (const uint8_t*)(g_bias_app+APP_SYMS[A_ISO_INSTR].value),
        NULL,NULL,NULL,&ierr);
    if(!iso){printf("[FAEE-FAIL] CreateIsolateGroup: %s\n",ierr?ierr:"(null)");return 1;}
    printf("[FAEE] isolate=%p\n",(void*)iso);
    if(FN(S_CUR_ISO,Dart_CurrentIsolate_fn)()!=iso){fail("current != iso");return 1;}

    /* ---- scope 设置 + E3-5 元数据探测 ---- */
    FN(S_ENTER_SCOPE,Dart_EnterScope_fn)();
    step("EnterScope OK");

    /* E3-5a: RootLibrary + LibraryUrl */
    printf("\n----- E3-5 元数据探测 -----\n");
    Dart_Handle root=FN(S_ROOT_LIB,Dart_HandleFn)();
    dump_handle("RootLibrary",root);
    if(!FN(S_IS_ERROR,Dart_IsError_fn)(root)&&!FN(S_IS_NULL,Dart_IsX_fn)(root)){
        Dart_Handle url=FN(S_LIB_URL,Dart_Unary_fn)(root);
        dump_handle("RootLibrary.url",url);
    }

    /* E3-5b: LookupLibrary("dart:core") */
    Dart_Handle core_name=FN(S_NEWSTR,Dart_NewStr_fn)("dart:core");
    Dart_Handle core=FN(S_LOOKUP_LIB,Dart_LookupLibrary_fn)(core_name);
    dump_handle("LookupLibrary(dart:core)",core);
    if(FN(S_IS_ERROR,Dart_IsError_fn)(core)){
        printf("[FAEE] NOTE: dart:core 查库失败（AOT 可能未保留该库名）\n");
    } else {
        Dart_Handle curl=FN(S_LIB_URL,Dart_Unary_fn)(core);
        dump_handle("dart:core.url",curl);

        /* 诊断：MakeRunnable 之前试 Invoke（不存在函数应返回 error） */
        if(getenv("FAEE_PRE_INVOKE")){
            Dart_Handle bad=FN(S_NEWSTR,Dart_NewStr_fn)("__no_such__");
            Dart_Handle zero=FN(S_NEWINT,Dart_NewInt_fn)(0);
            Dart_Handle zargs[1]={zero};
            printf("[FAEE][PRE-DIAG] Invoke(no-such) BEFORE MakeRunnable ...\n");fflush(stdout);
            Dart_Handle pr=FN(S_INVOKE,Dart_Invoke_fn)(core,bad,1,zargs);
            printf("[FAEE][PRE-DIAG] returned, is_error=%d\n",FN(S_IS_ERROR,Dart_IsError_fn)(pr));fflush(stdout);
            if(FN(S_IS_ERROR,Dart_IsError_fn)(pr)) printf("[FAEE][PRE-DIAG] err=%s\n",FN(S_GET_ERROR,Dart_GetError_fn)(pr));
        }
    }

    FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();

    /* ---- MakeRunnable ---- */
    FN(S_EXIT_ISO,Dart_ExitIsolate_fn)();
    if(FN(S_CUR_ISO,Dart_CurrentIsolate_fn)()!=NULL){fail("ExitIsolate 后 current 非空");return 1;}
    step("Dart_ExitIsolate -> current NULL");
    char* rerr=FN(S_MAKE_RUNNABLE,Dart_MakeRunnable_fn)(iso);
    if(rerr){printf("[FAEE-FAIL] MakeRunnable: %s\n",rerr);FN(S_ENTER_ISO,Dart_EnterIsolate_fn)(iso);return 1;}
    step("Dart_IsolateMakeRunnable 返回 NULL");
    FN(S_ENTER_ISO,Dart_EnterIsolate_fn)(iso);
    if(FN(S_CUR_ISO,Dart_CurrentIsolate_fn)()!=iso){fail("runnable 后无法重入");return 1;}
    step("runnable 后 EnterIsolate OK");

    /* ---- 诊断阶段：内存取证 ---- */
    if(strcmp(stage,"diag")==0){
        printf("\n===== DIAG 内存取证 =====\n");
        scan_memory();
        printf("===== DIAG 结束，进入 Invoke 复现（带 SIGSEGV 捕获）=====\n");
    }

    /* ---- E4: Dart_Invoke 验证执行链 ---- */
    if(strcmp(stage,"e4")==0){
        printf("\n----- E4 主动调用验证 -----\n");
        step("E4: EnterScope ...");
        FN(S_ENTER_SCOPE,Dart_EnterScope_fn)();
        step("E4: EnterScope OK");

        /* 目标库：优先用 argv[3] 指定的库名，否则 dart:core */
        const char* libname = (argc>3)?argv[3]:"dart:core";
        step("E4: NewStringFromCString(libname) ...");
        Dart_Handle lib_h=FN(S_NEWSTR,Dart_NewStr_fn)(libname);
        step("E4: LookupLibrary ...");
        Dart_Handle lib=FN(S_LOOKUP_LIB,Dart_LookupLibrary_fn)(lib_h);
        step("E4: LookupLibrary returned");
        if(FN(S_IS_ERROR,Dart_IsError_fn)(lib)){
            printf("[FAEE-FAIL] E4 查库失败 %s: %s\n",libname,FN(S_GET_ERROR,Dart_GetError_fn)(lib));
            FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();FN(S_EXIT_ISO,Dart_ExitIsolate_fn)();return 1;
        }
        printf("[FAEE] E4 target library=%s\n",libname);

        /* 若 argv[4] 指定函数名，用它 + argv[5]/argv[6] 两个整数参数；
           否则跑一组 dart:core 顶层纯函数候选，找到第一个 Invoke 成功的。 */
        if(argc>4){
            const char* fnname=argv[4];
            Dart_Handle fn_h=FN(S_NEWSTR,Dart_NewStr_fn)(fnname);
            /* 参数支持 "s:xxx" 字符串形式，否则按 int64 处理 */
            Dart_Handle a, b;
            if (argc > 5 && strncmp(argv[5], "s:", 2) == 0)
                a = FN(S_NEWSTR, Dart_NewStr_fn)(argv[5] + 2);
            else
                a = FN(S_NEWINT, Dart_NewInt_fn)((argc > 5) ? strtoll(argv[5], NULL, 10) : 7);
            if (argc > 6 && strncmp(argv[6], "s:", 2) == 0)
                b = FN(S_NEWSTR, Dart_NewStr_fn)(argv[6] + 2);
            else
                b = FN(S_NEWINT, Dart_NewInt_fn)((argc > 6) ? strtoll(argv[6], NULL, 10) : 7);
            Dart_Handle args[2] = {a, b};
            printf("[FAEE] E4 custom Invoke %s(%s, %s) ...\n", fnname,
                   (argc > 5) ? argv[5] : "7", (argc > 6) ? argv[6] : "7");
            fflush(stdout);
            Dart_Handle res=FN(S_INVOKE,Dart_Invoke_fn)(lib,fn_h,2,args);
            step("E4: Dart_Invoke returned");
            if(FN(S_IS_ERROR,Dart_IsError_fn)(res)){
                printf("[FAEE-FAIL] E4 %s: %s\n",fnname,FN(S_GET_ERROR,Dart_GetError_fn)(res));
            } else {
                dump_handle("E4 result",res);
                printf("\n[E4-PASS-CANDIDATE] 自定义函数 %s 执行链打通\n",fnname);
            }
        } else {
            /* 默认候选：dart:core 顶层纯函数（不依赖 dart:ui/io native）。
               identical(a,b)->bool 接收 2 参；其余为 0 参或按签名调整。 */
            struct { const char* name; int argc; int64_t a, b; } cands[] = {
                { "identical", 2, 7, 7 },
                { "print",     1, 0, 0 },  /* print(Object) 有副作用但纯 Dart，可能可接受 */
            };
            bool any_ok=false;
            for(unsigned i=0;i<sizeof(cands)/sizeof(cands[0]);i++){
                Dart_Handle fn_h=FN(S_NEWSTR,Dart_NewStr_fn)(cands[i].name);
                Dart_Handle a=FN(S_NEWINT,Dart_NewInt_fn)(cands[i].a);
                Dart_Handle b=FN(S_NEWINT,Dart_NewInt_fn)(cands[i].b);
                Dart_Handle args[2]={a,b};
                printf("[FAEE] E4 try Invoke %s ...\n",cands[i].name);
                fflush(stdout);
                Dart_Handle res=FN(S_INVOKE,Dart_Invoke_fn)(lib,fn_h,cands[i].argc,args);
                printf("[FAEE]   Invoke returned\n"); fflush(stdout);
                if(FN(S_IS_ERROR,Dart_IsError_fn)(res)){
                    printf("[FAEE]   -> 失败: %s\n",FN(S_GET_ERROR,Dart_GetError_fn)(res));
                } else {
                    dump_handle("E4 result",res);
                    if(strcmp(cands[i].name,"identical")==0){
                        bool bv=false; Dart_Handle r=FN(S_BOOL_VALUE,Dart_BoolValue_fn)(res,&bv);
                        if(!FN(S_IS_ERROR,Dart_IsError_fn)(r))
                            printf("[FAEE]   identical(7,7) = %s (期望 true)\n",bv?"true":"false");
                    }
                    any_ok=true;
                    printf("\n[E4-PASS-CANDIDATE] Dart_Invoke 执行链打通（函数=%s，待真机确认 + 换业务函数）\n",cands[i].name);
                    break;
                }
            }
            if(!any_ok) printf("[FAEE] E4 所有默认候选均失败 —— 尝试 faee_host <dir> e4 <lib> <fn> <x> <y> 指定函数\n");
        }
        FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();
    } else {
        printf("\n[E3-PASS-CANDIDATE] runnable 达成（待真机复现确认）\n");
    }

    printf("\n[FAEE] 完成 stage=%s。本轮仅编译验证，未上真机。\n",stage);
    FN(S_EXIT_ISO,Dart_ExitIsolate_fn)();
    return 0;
}
