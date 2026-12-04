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
#include <setjmp.h>
#include <unistd.h>
#include <sys/mman.h>

#include "dart_api_3.11.5.h"
#include "faee_probe_config.h"

/* ---------------- VM API 符号表（load_bias + st_value） ---------------- */
static const struct { const char* name; uintptr_t value; } VM_SYMS[] = {
    FAEE_VM_SYMS_ENTRIES
};
enum {
    S_INIT=0, S_CREATE_ISO, S_CUR_ISO, S_ENTER_ISO, S_EXIT_ISO, S_SHUTDOWN_ISO,
    S_ENTER_SCOPE, S_EXIT_SCOPE, S_MAKE_RUNNABLE, S_INVOKE, S_LOOKUP_LIB,
    S_ROOT_LIB, S_LIB_URL, S_GET_CLASS, S_NEWSTR, S_NEWINT, S_NEWBOOL,
    S_STR_TO_CSTR, S_INT_TO_I64, S_BOOL_VALUE, S_IS_ERROR, S_GET_ERROR,
    S_IS_NULL, S_IS_STRING, S_IS_INTEGER, S_IS_LIB, S_GET_FIELD, S_INVOKE_CLOSURE,
    S_NEW_LIST, S_TOSTR, S_IS_LIST, S_LIST_LEN,
};
#define VM_SYMS_N (sizeof(VM_SYMS)/sizeof(VM_SYMS[0]))

static const struct { const char* name; uintptr_t value; } APP_SYMS[] = {
    FAEE_APP_SYMS_ENTRIES
};
enum { A_VM_DATA=0, A_VM_INSTR, A_ISO_DATA, A_ISO_INSTR };

static const uint8_t DART_INIT_FIRST32[32] = FAEE_DART_INIT_FIRST32;
static const uintptr_t FLAGS_INITIALIZED_ADDR = FAEE_FLAGS_INITIALIZED_ADDR;
/* FLAG_precompiled_mode（runtime/vm/flags.cc 全局，bool）：
 * 引擎 DartVM 初始化时置 1；FAEE 手动置 1。E4 根因（LLDB 实证）：
 * 值为 0 时 NativeEntry::LinkNativeCall 走非 AOT 分支，不跳过 stub 帧，
 * 拿到 stub 的 Code（function_=null）→ Function::Owner() 解引用 null → SIGSEGV */
static const uintptr_t FLAG_PRECOMPILED_MODE_ADDR = FAEE_FLAG_PRECOMPILED_MODE_ADDR;
/* E12: FLAG_interpret_irregexp（BSS +0xaf5170，llvm-nm 于 libflutter_symbols.so 定位）
 * 源码 object.cc:27610：if (!FLAG_interpret_irregexp) 才走 CreateSpecializedFunction 循环。
 * 置 1 后 RegExp 走解释执行路径，规避 AOT 下
 *   regexp.cc:5549 CreateSpecializedFunction -> object.cc:9223 CreateNameArray UNREACHABLE。
 * 通过环境变量 FAEE_IRREGEXP=1 显式开启，默认不改，保持 E6/E8/E9/E11 既有行为。 */
static const uintptr_t FLAG_INTERPRET_IRREGEXP_ADDR = FAEE_FLAG_INTERPRET_IRREGEXP_ADDR;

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
typedef Dart_Handle (*Dart_GetField_fn)(Dart_Handle,Dart_Handle);
typedef Dart_Handle (*Dart_InvokeClosure_fn)(Dart_Handle,int,Dart_Handle*);
typedef Dart_Handle (*Dart_NewList_fn)(intptr_t);
typedef Dart_Handle (*Dart_ToString_fn)(Dart_Handle);
typedef bool (*Dart_IsList_ft)(Dart_Handle);
typedef Dart_Handle (*Dart_ListLength_fn)(Dart_Handle);
typedef bool (*Dart_IsNull_ft)(Dart_Handle);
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
typedef bool (*Dart_IsLib_fn)(Dart_Handle);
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
static uintptr_t g_vm_instr_sz = FAEE_VM_INSTR_SZ, g_iso_instr_sz = FAEE_ISO_INSTR_SZ;
static uintptr_t g_vm_rodata, g_iso_rodata; /* = OneByteString::DataStart */
static uintptr_t g_vm_data_sz = 0x4800;    /* VM 流 0x41cc + VM RO image（到 ISO_DATA 止） */
static uintptr_t g_iso_data_sz = 0x69b4c0; /* ISO 流 0x5a4819 + ISO RO image（到 VM_INSTR 止） */

/* BSS 三个 DLRT 槽的函数地址（libflutter .symtab，E2-0 符号包） */
static const uintptr_t DLRT_ADDR[3] = {
    FAEE_DLRT_0, /* DLRT_GetFfiCallbackMetadata */
    FAEE_DLRT_1, /* DLRT_ExitTemporaryIsolate */
    FAEE_DLRT_2, /* DLRT_ExitIsolateGroupBoundIsolate */
};

struct region { uintptr_t start, end; bool w; };
static struct region g_regs[8192];
static int g_nregs = 0;
static int g_skipped = 0;

static bool in_range(uintptr_t p, uintptr_t base, uintptr_t sz) {
    return p >= base && p < base + sz;
}
static void parse_maps(void) {
    if (g_nregs > 0) return;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) { printf("[DIAG] maps 打开失败\n"); return; }
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (g_nregs >= 8192) { g_skipped++; continue; }
        uintptr_t s, e; char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &s, &e, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        g_regs[g_nregs].start = s;
        g_regs[g_nregs].end = e;
        g_regs[g_nregs].w = (perms[1] == 'w');
        g_nregs++;
    }
    fclose(f);
}
/* 打印指定模块的加载基址（用于把运行时地址换算成 libapp.so 的文件 vaddr） */
static void print_module_base(const char* needle) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        uintptr_t s;
        if (sscanf(line, "%lx", &s) != 1) continue;
        printf("[E6] MODBASE %s = 0x%lx\n", needle, (unsigned long)s);
        break;
    }
    fclose(f);
}
static bool is_readable(uintptr_t p) {
    for (int i = 0; i < g_nregs; i++)
        if (p >= g_regs[i].start && p < g_regs[i].end) return true;
    return false;
}
static bool is_writable(uintptr_t p) {
    for (int i = 0; i < g_nregs; i++)
        if (p >= g_regs[i].start && p < g_regs[i].end) return g_regs[i].w;
    return false;
}

/* 指针归属分类（对 rodata_ 定性用） */
static void classify_ptr(uintptr_t p, char* out, size_t n) {
    if (p == 0) { snprintf(out, n, "NULL"); return; }
    struct { uintptr_t b, sz; const char* nm; } tab[] = {
        { g_vm_data,  g_vm_data_sz,  "VM_DATA" },
        { g_iso_data, g_iso_data_sz, "ISO_DATA" },
        { g_vm_instr, g_vm_instr_sz, "VM_INSTR" },
        { g_iso_instr, g_iso_instr_sz, "ISO_INSTR" },
    };
    for (int i = 0; i < 4; i++)
        if (in_range(p, tab[i].b, tab[i].sz)) {
            snprintf(out, n, "%s+0x%lx", tab[i].nm,
                     (unsigned long)(p - tab[i].b));
            return;
        }
    int r = -1;
    for (int i = 0; i < g_nregs; i++)
        if (p >= g_regs[i].start && p < g_regs[i].end) { r = i; break; }
    if (r < 0) { snprintf(out, n, "未映射!"); return; }
    snprintf(out, n, "region[%d](w=%d)+0x%lx", r, g_regs[r].w ? 1 : 0,
             (unsigned long)(p - g_regs[r].start));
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

/* ---- ReadUnsigned（Dart 流编码）：续字节高位 0 贡献 b<<s，
 * 终结字节高位 1 贡献 (b-128)<<s（实测验证过的精确语义） ---- */
static uint64_t rd_unsigned(const uint8_t** pp) {
    const uint8_t* p = *pp;
    uint64_t v = 0;
    int s = 0;
    while (s <= 63) {
        uint8_t b = *p++;
        if (b & 0x80) { v += (uint64_t)(b - 0x80) << s; break; }
        v += (uint64_t)b << s;
        s += 7;
    }
    *pp = p;
    return v;
}

/* 解码快照流头：magic/length/kind/features + 反序列化器 5 个 ReadUnsigned 字段 */
static void decode_stream(const char* name, uintptr_t base,
                          uint64_t* out_len, uint64_t* out_doff) {
    const uint8_t* p = (const uint8_t*)base;
    uint32_t magic = *(const uint32_t*)p;
    printf("[DIAG] %s stream @0x%lx: magic=0x%08x len=%llu kind=%llu\n",
           name, (unsigned long)base, magic,
           (unsigned long long)*(const uint64_t*)(p + 4),
           (unsigned long long)*(const uint64_t*)(p + 12));
    /* features: Snapshot::kHeaderSize(0x14) 起 NUL 结尾字符串 */
    const uint8_t* f = p + 0x14;
    const uint8_t* e = f;
    while (*e && e - f < 2048) e++;
    printf("[DIAG] %s features(%d): \"%.140s\"\n", name, (int)(e - f),
           (const char*)f);
    const uint8_t* q = e + 1;
    uint64_t nbase = rd_unsigned(&q);
    uint64_t nobj = rd_unsigned(&q);
    uint64_t nclu = rd_unsigned(&q);
    uint64_t tlen = rd_unsigned(&q);
    uint64_t doff = rd_unsigned(&q);
    printf("[DIAG] %s header: base_objects=%llu objects=%llu clusters=%llu table_len=%llu data_off=0x%llx\n",
           name, (unsigned long long)nbase, (unsigned long long)nobj,
           (unsigned long long)nclu, (unsigned long long)tlen,
           (unsigned long long)doff);
    if (out_len) *out_len = *(const uint64_t*)(p + 4);
    if (out_doff) *out_doff = doff;
}

/* RO data image 取证：Snapshot::DataImage() = 流末尾 RoundUp(length,
 * kObjectStartAlignment) —— 与快照流同一 ELF .rodata 段，紧随其后。
 * 头 = [Data长度 u32][kNoInstructionsSection=0 u32][0 填充到 kHeaderSize]。
 * data_off=0x40 → 第一个 RO 对象 @RO+0x40（Image::kHeaderSize=0x40）。
 * OneByteString: tags@0 hash@8 len@16, Data@24 =
 * {canon_off, length, first_entry_with_code, pad} + DataEntry{pc,sm}×N。 */
static void ro_forensics(const char* name, uintptr_t data_base,
                         uintptr_t ro_bound, uint64_t stream_len,
                         uint64_t instr_size, uint64_t table_len) {
    printf("\n----- %s RO data image 定位（流末尾对齐处）-----\n", name);
    uintptr_t ro = 0;
    for (int al = 16; al <= 4096; al <<= 1) {
        uintptr_t c = data_base +
            ((stream_len + al - 1) & ~((uintptr_t)al - 1));
        if (c + 0x20 > ro_bound) continue;
        uint32_t dl = *(uint32_t*)c;
        if (*(uint32_t*)(c + 4) == 0 && *(uint32_t*)(c + 8) == 0 &&
            dl > 0 && dl < 0x2000000 && c + dl <= ro_bound + 0x1000) {
            printf("[DIAG] %s RO image (align=%d) @0x%lx: data_len=0x%x "
                   "(距边界余量 0x%lx)\n", name, al, (unsigned long)c, dl,
                   (unsigned long)(ro_bound - c - dl));
            if (!ro) ro = c;
        }
    }
    if (!ro) {
        printf("[DIAG] %s RO image 未找到候选，流末尾 dump://n", name);
        dump_mem(name, data_base + stream_len - 0x20, 0x40);
        return;
    }
    dump_mem("[DIAG] RO头", ro, 0x40);
    /* 第一个 RO 对象 @RO+0x40（data_off=0x40），应为 OneByteString 包裹的
     * InstructionsTable::Data */
    uintptr_t obj = ro + 0x40;
    if (!is_readable(obj) || !is_readable(obj + 0x40)) {
        printf("[DIAG] %s RO+0x40 不可读\n", name);
        return;
    }
    printf("[DIAG] %s 首对象 @RO+0x40: tags=0x%08x hash=0x%lx len=%lu\n",
           name, *(const uint32_t*)obj,
           (unsigned long)*(const uint64_t*)(obj + 8),
           (unsigned long)*(const uint64_t*)(obj + 16));
    if (name[0] == 'I') g_iso_rodata = obj + 16; else g_vm_rodata = obj + 16;
    printf("[DIAG] %s DataStart(rodata_候选)=0x%lx\n", name, (unsigned long)(obj + 16));
    const uint32_t* d = (const uint32_t*)(obj + 24);
    printf("[DIAG] %s Data @obj+24: canon_off=0x%x length=%u fec=%u pad=%u "
           "(table_len=%llu)\n", name, d[0], d[1], d[2], d[3],
           (unsigned long long)table_len);
    printf("[DIAG] %s entries[0..3] pc_off=%u/%u/%u/%u (应递增且<0x%llx)\n",
           name, d[4], d[6], d[8], d[10], (unsigned long long)instr_size);
    if (d[1] >= table_len && d[1] < table_len + 64 &&
        d[2] <= d[1] && d[3] == 0 && d[4] < d[6] && d[6] < d[8])
        printf("[DIAG] %s ★★ RO+0x40 = instructions 表 rodata，验证自洽 ★★\n",
               name);
    else {
        printf("[DIAG] %s RO+0x40 与预期不符，dump 0x40-0x90:\n", name);
        dump_mem(name, obj, 0x50);
    }
}

static void dump_table_hit(const char* kind, uintptr_t p) {
    /* UntaggedInstructionsTable 真实布局（vm_raw_object.h）:
     * tags@+0 code_objects@+8 length_@+0x10 rodata_@+0x18
     * start_pc_@+0x20 end_pc_@+0x28 */
    uint64_t len = *(uint64_t*)(p + 0x10);
    uintptr_t rod = *(uintptr_t*)(p + 0x18);
    uintptr_t spc = *(uintptr_t*)(p + 0x20);
    uintptr_t epc = *(uintptr_t*)(p + 0x28);
    printf("[DIAG] === %s InstructionsTable @obj=0x%lx ===\n", kind,
           (unsigned long)p);
    printf("[DIAG]   tags=0x%08x code_objects=0x%lx length_=%lu\n",
           *(const uint32_t*)p, (unsigned long)*(const uint64_t*)(p + 8),
           (unsigned long)len);
    printf("[DIAG]   rodata_=0x%lx start_pc_=0x%lx end_pc_=0x%lx\n",
           (unsigned long)rod, (unsigned long)spc, (unsigned long)epc);
    if (rod >= g_iso_data && rod < g_iso_data + g_iso_data_sz)
        printf("[DIAG]   rodata_ = ISO_DATA+0x%lx\n",
               (unsigned long)(rod - g_iso_data));
    else if (rod >= g_vm_data && rod < g_vm_data + g_vm_data_sz)
        printf("[DIAG]   rodata_ = VM_DATA+0x%lx\n",
               (unsigned long)(rod - g_vm_data));
    else
        printf("[DIAG]   rodata_ 不在 data image 内 <<< 可疑\n");
    if (rod && is_readable(rod) && is_readable(rod + 31)) {
        const uint32_t* w = (const uint32_t*)rod;
        printf("[DIAG]   Data{canon=0x%x L=%u fec=%u pad=%u}\n",
               w[0], w[1], w[2], w[3]);
        printf("[DIAG]   entries[0..3] pc_off=%u/%u/%u/%u\n",
               w[4], w[6], w[8], w[10]);
    } else {
        printf("[DIAG]   rodata_=0x%lx 不可读 <<< 即崩溃根源\n",
               (unsigned long)rod);
    }
}


/* 按 EndInstructions 反汇编得到的真实链路读取：
 * Isolate+0x38 -> IsolateGroup, IsolateGroup+0x20 -> ObjectStore,
 * ObjectStore+0x800 -> instructions_tables_(GrowableObjectArray) */
static uintptr_t untag(uintptr_t p) { return p & 0x00FFFFFFFFFFFFFFULL; }

/* ===== 判别实验：vm isolate group 的 OS+0x800 是否有合法表 =====
 * Dart::vm_isolate_ @ BSS bias+0xaf8868（反汇编 0x955f4c 回退路径已证实）
 * [vm_isolate+0x38]=group, [group+0x20]=os, [os+0x800]=instructions_tables
 * 若 vm 表合法且 app 表垃圾 → EndInstructions 注册到了 vm group（TLS 未切换）
 * 若两边都垃圾 → EndInstructions 未执行或 instructions_table_ 为 null 早退
 */
/* ===== ITSCAN v2: 从 vm 表提取 InstructionsTable 特征, 再按 cid 扫 app 堆 =====
 * UntaggedInstructionsTable (raw_object_3115.h:2435):
 *   @0 tags(u32) @8 code_objects(完整8B指针) @0x10 length(intptr)
 *   @0x18 rodata(const Data*) @0x20 start_pc @0x28 end_pc
 * cid = (tags >> 12) & 0xFFFFF
 */
static sigjmp_buf g_scan_jmp;
static volatile int g_scan_active = 0;
static void scan_for_itable(void) {
    parse_maps();
    /* ---- 1. vm group 的 InstructionsTable ---- */
    uintptr_t pvm = g_bias_flutter + FAEE_VM_ISOLATE_ADDR;
    if (!is_readable(pvm + 8)) { printf("[ITSCAN] BSS 不可读\n"); return; }
    uintptr_t vm_iso = *(uintptr_t*)pvm;
    if (!vm_iso || !is_readable(untag(vm_iso) + 0x40)) return;
    uintptr_t vg = untag(*(uintptr_t*)(untag(vm_iso) + 0x38));
    if (!vg || !is_readable(vg + 0x40)) return;
    uintptr_t vs = untag(*(uintptr_t*)(vg + 0x20));
    if (!vs || !is_readable(vs + 0x810)) return;
    uintptr_t vt = *(uintptr_t*)(vs + 0x800);
    if (!vt || !is_readable(untag(vt))) { printf("[ITSCAN] vm 表不可读\n"); return; }
    uintptr_t t0 = untag(vt) - 1;
    uintptr_t hb = t0 & 0xFFFFFFFF00000000ULL;
    uint32_t tdata = *(uint32_t*)(t0 + 0x10);
    uintptr_t arr = untag(hb | (uintptr_t)tdata) - 1;
    if (!is_readable(arr + 0x14)) { printf("[ITSCAN] vm data Array 不可读\n"); return; }
    uint32_t alen = *(uint32_t*)(arr + 0xc);
    uint32_t e0 = *(uint32_t*)(arr + 0x10);
    printf("[ITSCAN] vm tables data Array@0x%lx len(Smi)=0x%x, elem0=0x%x\n",
           (unsigned long)arr, alen, e0);
    if (((alen >> 1) < 1) || (e0 & 1) != 1) { printf("[ITSCAN] vm 表为空\n"); return; }
    uintptr_t vit = untag(hb | (uintptr_t)e0) - 1;
    if (!is_readable(vit + 0x30)) { printf("[ITSCAN] vm IT 对象不可读\n"); return; }
    uint32_t vtags = *(uint32_t*)vit;
    uint32_t vcid = (vtags >> 12) & 0xFFFFFu;
    uintptr_t vit_code_objects = *(uintptr_t*)(vit + 8);
    printf("[ITSCAN] vm IT @0x%lx tags=0x%08x cid=%u\n",
           (unsigned long)vit, vtags, vcid);
    printf("[ITSCAN] vm IT: code_objects=0x%lx length=%ld start_pc=0x%lx end_pc=0x%lx rodata=0x%lx\n",
           (unsigned long)*(uintptr_t*)(vit + 8),
           (long)*(intptr_t*)(vit + 0x10),
           (unsigned long)*(uintptr_t*)(vit + 0x20),
           (unsigned long)*(uintptr_t*)(vit + 0x28),
           (unsigned long)*(uintptr_t*)(vit + 0x18));
    dump_mem("VM_CO", vit_code_objects - 1, 0x20);
    dump_mem("VM_ARR", arr, 0x20);
    printf("[ITSCAN] 对照数组在 g_regs? %d\n", is_readable(vit_code_objects));
    /* ---- 2+3 合并扫描: 所有可读区域（vm isolate 堆是 r-- 只读! 不能按 w 筛） ---- */
    {
        const uint32_t want173 = (uint32_t)(173u << 1);
        const uintptr_t vmco = vit_code_objects & ~1ULL;
        int hit173 = 0, vmhit = 0, found = 0;
        long scanned_mb = 0;
        for (int r = 0; r < g_nregs; r++) {
            uintptr_t st = g_regs[r].start, en = g_regs[r].end;
            if (en - st > 768u*1024*1024) continue;
            scanned_mb += (long)((en - st) >> 20);
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) {
                /* 该区域有未提交页，跳过 */
                printf("[ITSCAN] 区域 0x%lx-0x%lx 读保护，跳过剩余部分\n",
                       (unsigned long)st, (unsigned long)en);
                g_scan_active = 0;
                continue;
            }
            for (uintptr_t obj = (st + 7) & ~7ULL; obj + 0x30 <= en; obj += 8) {
                uint32_t tg = *(volatile uint32_t*)obj;
                uint32_t ln = *(volatile uint32_t*)(obj + 0xc);
                if (ln == want173) {
                    hit173++;
                    if (obj == vmco) vmhit = 1;
                    if (hit173 <= 5)
                        printf("[ITSCAN] Smi(173) Array @0x%lx %s\n", (unsigned long)obj,
                               obj == vmco ? "<<< vm code_objects!" : "");
                }
                if (((tg >> 12) & 0xFFFFFu) == vcid &&
                    *(volatile intptr_t*)(obj + 0x10) == 61069) {
                    printf("[ITSCAN] app IT 确认 @0x%lx code_objects=0x%lx length=61069 "
                           "start_pc=0x%lx end_pc=0x%lx\n",
                           (unsigned long)obj,
                           (unsigned long)*(volatile uintptr_t*)(obj + 8),
                           (unsigned long)*(volatile uintptr_t*)(obj + 0x20),
                           (unsigned long)*(volatile uintptr_t*)(obj + 0x28));
                    found++;
                }
            }
            g_scan_active = 0;
        }
        printf("[ITSCAN] 扫描 %ldMB 全部可读区域\n", scanned_mb);
        printf("[ITSCAN] 对照: Smi(173) 命中 %d 处, vm code_objects 覆盖=%s\n",
               hit173, vmhit ? "YES(方法有效)" : "NO(仍无效)");
        if (!found)
            printf("[ITSCAN] 全内存无 length=61069 的 cid=%u 对象 —— InstructionsTable::New 未执行/失败\n", vcid);
    }
}

static void inspect_vm_group(void) {
    parse_maps();
    uintptr_t pvm = g_bias_flutter + FAEE_VM_ISOLATE_ADDR;
    if (!is_readable(pvm + 8)) { printf("[VMG] vm_isolate_ BSS 不可读 @0x%lx\n", (unsigned long)pvm); return; }
    uintptr_t vm_iso = *(uintptr_t*)pvm;
    printf("[VMG] Dart::vm_isolate_ = 0x%lx\n", (unsigned long)vm_iso);
    if (!vm_iso || !is_readable(untag(vm_iso) + 0x40)) { printf("[VMG] vm isolate 无效\n"); return; }
    uintptr_t vg = untag(*(uintptr_t*)(untag(vm_iso) + 0x38));
    printf("[VMG] vm group = 0x%lx\n", (unsigned long)vg);
    if (!vg || !is_readable(vg + 0x40)) { printf("[VMG] vm group 无效\n"); return; }
    uintptr_t vs = untag(*(uintptr_t*)(vg + 0x20));
    printf("[VMG] vm ObjectStore = 0x%lx (read=%d)\n", (unsigned long)vs, is_readable(vs + 0x810));
    if (!vs || !is_readable(vs + 0x810)) return;
    uintptr_t vt = *(uintptr_t*)(vs + 0x800);
    printf("[VMG] vm OS+0x800 = 0x%lx readable=%d\n", (unsigned long)vt, is_readable(untag(vt)));
    if (is_readable(untag(vt))) {
        dump_mem("VMG_TABLE", untag(vt), 0x40);
        /* tables->length()：Smi 在对象 +0xc（u32 压缩） */
        uint32_t vlen = *(uint32_t*)(untag(vt) + 0xc);
        printf("[VMG] vm tables length(Smi u32)=0x%x -> %d\n", vlen, (int32_t)vlen >> 1);
        /* tables->data()：+0x10 处压缩指针 */
        uint32_t vdata = *(uint32_t*)(untag(vt) + 0x10);
        uintptr_t dptr = (untag(vt) & 0xFFFFFFFF00000000ULL) | vdata;
        printf("[VMG] vm tables data = 0x%lx readable=%d\n", (unsigned long)dptr, is_readable(untag(dptr)));
    }
    Dart_Isolate iso = FN(S_CUR_ISO, Dart_CurrentIsolate_fn)();
    if (iso) {
        uintptr_t ag = untag(*(uintptr_t*)(untag((uintptr_t)iso) + 0x38));
        uintptr_t as = untag(*(uintptr_t*)(ag + 0x20));
        uintptr_t at = *(uintptr_t*)(as + 0x800);
        printf("[VMG] app OS+0x800 = 0x%lx readable=%d\n", (unsigned long)at, is_readable(untag(at)));
        printf("[VMG] ===判别=== vm表%s / app表%s -> %s\n",
               is_readable(untag(vt)) ? "合法" : "垃圾",
               is_readable(untag(at)) ? "合法" : "垃圾",
               (is_readable(untag(vt)) && !is_readable(untag(at)))
                   ? "注册写到了 vm group（TLS 未切换）"
                   : (!is_readable(untag(vt)) ? "EndInstructions 未执行或早退" : "两边都合法?"));
    }
}

static void inspect_objectstore(void) {
    parse_maps();
    Dart_Isolate iso = FN(S_CUR_ISO, Dart_CurrentIsolate_fn)();
    if (!iso) { printf("[OBJS] 无当前 isolate\n"); return; }
    uintptr_t I = untag((uintptr_t)iso);
    printf("[OBJS] Isolate=0x%lx (read=%d)\n", (unsigned long)I, is_readable(I + 0x40));
    if (!is_readable(I + 0x40)) return;
    uintptr_t G = untag(*(uintptr_t*)(I + 0x38));
    printf("[OBJS] Isolate+0x38 -> Group=0x%lx (read=%d)\n",
           (unsigned long)G, is_readable(G + 0x40));
    if (!is_readable(G + 0x40)) return;
    uintptr_t S = untag(*(uintptr_t*)(G + 0x20));
    printf("[OBJS] Group+0x20 -> ObjectStore=0x%lx (read=%d)\n",
           (unsigned long)S, is_readable(S + 0x810));
    if (!is_readable(S + 0x810)) return;
    uintptr_t T = untag(*(uintptr_t*)(S + 0x800));
    printf("[OBJS] ObjectStore+0x800 -> instructions_tables=0x%lx %s\n",
           (unsigned long)T, T ? "" : "<<< NULL（未注册）");
    {   int n = 0;
        for (int i = 0; i < g_nregs && n < 6; i++)
            if ((g_regs[i].start >> 32) == 0x72u ||
                (g_regs[i].start <= 0x72014fdfe0ULL && g_regs[i].end > 0x72014fdfe0ULL)) {
                printf("[OBJS] heap区[%d] 0x%lx-0x%lx (0x%lx) w=%d\n", i,
                       (unsigned long)g_regs[i].start, (unsigned long)g_regs[i].end,
                       (unsigned long)(g_regs[i].end - g_regs[i].start), g_regs[i].w);
                n++;
            }
    }
    {   char cls[128]; classify_ptr(T, cls, sizeof(cls));
        printf("[OBJS] tables 归属: %s\n", cls);
        classify_ptr(T - 1, cls, sizeof(cls));
        printf("[OBJS] tables-1 归属: %s\n", cls);
        dump_mem("OS+0x7D0", S + 0x7d0, 0x60); }
    /* 纠正：本构建启用指针压缩（ReadFill 中 refs 为 4 字节）。
       instructions_tables_ 应按 u32 读，高 32 位继承 heap base。 */
    {
        uint32_t lo = *(const uint32_t*)(S + 0x800);
        uint32_t hi = *(const uint32_t*)(S + 0x804);
        printf("[OBJS] +0x800 拆分: lo(u32)=0x%08x hi(u32)=0x%08x 8B=0x%lx\n",
               lo, hi, (unsigned long)*(const uint64_t*)(S + 0x800));
        int found = 0;
        for (int i=0; i<g_nregs && !found; i++) {
            uintptr_t base = g_regs[i].start & 0xFFFFFFFF00000000ULL;
            uintptr_t d = base | (uintptr_t)lo;
            if (is_readable(d) && is_readable(d + 0x20)) {
                printf("[OBJS] 解压命中 region[%d] base=0x%lx -> 0x%lx\n",
                       i, (unsigned long)base, (unsigned long)d);
                dump_mem("GOA_DECOMP", d, 0x40);
                found = 1;
            }
        }
        if (!found) printf("[OBJS] 解压候选均不可读 -> lo 不是合法压缩对象指针\n");
    }
    if (T) {
        dump_mem("INSTR_TABLES", T, 0x40);
        if (is_readable(T + 0x20)) {
            uintptr_t d = *(uintptr_t*)(T + 8);
            uintptr_t l1 = *(uintptr_t*)(T + 0x10), l2 = *(uintptr_t*)(T + 0x18);
            printf("[OBJS] 候选: data@+8=0x%lx len(+0x10)=%ld len(+0x18)=%ld\n",
                   (unsigned long)d, (long)l1, (long)l2);
            if (is_readable(d)) {
                dump_mem("GOA_DATA", d, 0x40);
                uintptr_t e0 = *(uintptr_t*)(d + 0x10);
                printf("[OBJS] data[0]=0x%lx\n", (unsigned long)e0);
                if (is_readable(e0 + 0x30)) dump_mem("TABLE", e0, 0x40);
            }
        }
    }
    /* InstructionsSection 重定位字段与实际加载基址的关系 */
    if (is_readable(g_iso_instr + 0x80)) {
        uintptr_t bss_off = *(uintptr_t*)(g_iso_instr + 0x50);
        uintptr_t reloc = *(uintptr_t*)(g_iso_instr + 0x58);
        printf("[OBJS] ISO_INSTR: bss_off=0x%lx reloc=0x%lx | bias_app=0x%lx "
               "bias+reloc=0x%lx actual=0x%lx %s\n",
               (unsigned long)bss_off, (unsigned long)reloc,
               (unsigned long)g_bias_app,
               (unsigned long)(g_bias_app + reloc), (unsigned long)g_iso_instr,
               (g_bias_app + reloc == g_iso_instr) ? "一致" : "<<< 不一致");
    }
}


/* ===== 唯一问题：AOT 的 Code 对象有没有被反序列化进堆？ =====
 * 静态依据（libflutter.so 反汇编 CodeDeserializationCluster::ReadFill @0x8ddad8）：
 *   mov w24,#0x2834 ; movk w24,#1,lsl#16  -> tags_ = 0x12834
 *   stur x24,[x23,#-1]                    -> 对象头 8 字节写到对象起点
 *   cid = (tags >> 12) & 0xfffff = 0x12 = 18 = kCodeCid
 *   refs 数组元素 4 字节压缩值 -> 本构建启用指针压缩
 * 两条独立指纹，不依赖字段布局猜测：
 *   F1 对象头 (tags & 0xffffff00) == 0x12800
 *   F2 u64 落在 instructions image 内（Code::entry_point_ / monomorphic_entry_point_ 裸 PC）
 *   F1+F2 同体（头后紧跟两个 instr-image 指针）= Code 对象，误报概率极低
 */
static void code_forensics(void) {
    parse_maps();
    const uint64_t CODE_TAGS = 0x12834ULL;
    const uint64_t CODE_MASK = 0xFFFFFF00ULL;  /* 保留 cid+size，忽略低 8 位 GC bits */
    uintptr_t vi0=g_vm_instr,  vi1=g_vm_instr+g_vm_instr_sz;
    uintptr_t ii0=g_iso_instr, ii1=g_iso_instr+g_iso_instr_sz;
    long n_head=0, n_pc=0, n_pc_iso=0, n_pc_vm=0, n_pair=0;
    uintptr_t head_hit[6]={0}, pc_hit[6]={0};
    int nhead=0, npc=0;
    for (int r=0; r<g_nregs; r++) {
        /* vm isolate 堆为 r-- 只读(mprotect)，不能按 w 筛——扫描所有可读区域 */
        uintptr_t st=g_regs[r].start, en=g_regs[r].end;
        if (en - st > 512u*1024*1024) continue;
        g_scan_active = 1;
        if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; continue; }
        for (uintptr_t p=(st+7)&~(uintptr_t)7; p+0x20<=en; p+=8) {
            uint64_t v = *(uint64_t*)p;
            if ((v & CODE_MASK) == (CODE_TAGS & CODE_MASK)) {
                n_head++;
                if (nhead<6) head_hit[nhead++]=p;
                uint64_t a=*(uint64_t*)(p+8), b=*(uint64_t*)(p+0x10);
                if (((a>=ii0&&a<ii1)||(a>=vi0&&a<vi1)) &&
                    ((b>=ii0&&b<ii1)||(b>=vi0&&b<vi1))) n_pair++;
            }
            if (v>=ii0 && v<ii1) { n_pc++; n_pc_iso++; if(npc<6) pc_hit[npc++]=p; }
            else if (v>=vi0 && v<vi1) { n_pc++; n_pc_vm++; if(npc<6) pc_hit[npc++]=p; }
        }
        g_scan_active = 0;
    }
    printf("[CODE] ===== Code 对象存在性判定 =====\n");
    printf("[CODE] CODE_TAGS=0x12834 kCodeCid=18 | ISO_INSTR=[0x%lx,0x%lx) VM_INSTR=[0x%lx,0x%lx)\n",
           (unsigned long)ii0,(unsigned long)ii1,(unsigned long)vi0,(unsigned long)vi1);
    printf("[CODE] F1 Code对象头命中 = %ld\n", n_head);
    printf("[CODE] F2 裸PC落在instr = %ld (ISO=%ld VM=%ld)\n", n_pc,n_pc_iso,n_pc_vm);
    printf("[CODE] F1+F2 同体(Code双入口) = %ld\n", n_pair);
    printf("[CODE] 判定: %s\n",
           n_pair>0 ? ">>> Code 对象已加载进堆 <<<" :
           (n_head>0 ? ">>> 有 Code 头但无双入口（需看 dump）<<<" :
                       ">>> Code 对象未加载（0 命中）<<<"));
    /* head 命中的 heap-base 分布直方图（区分 vm 堆 / app 堆 / 其他） */
    {
        #define MAXHB 16
        struct { uint64_t hb; long n; } hbs[MAXHB]; int nhb=0;
        for (int r2=0; r2<g_nregs; r2++) {
            uintptr_t st2=g_regs[r2].start, en2=g_regs[r2].end;
            if (en2 - st2 > 512u*1024*1024) continue;
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; continue; }
            for (uintptr_t p2=(st2+7)&~(uintptr_t)7; p2+0x20<=en2; p2+=8) {
                uint64_t v2 = *(uint64_t*)p2;
                if ((v2 & CODE_MASK) != (CODE_TAGS & CODE_MASK)) continue;
                uint64_t hb2 = p2 & 0xFFFFFFFF00000000ULL;
                int k2; for (k2=0; k2<nhb; k2++) if (hbs[k2].hb==hb2) break;
                if (k2==nhb && nhb<MAXHB) { hbs[nhb].hb=hb2; hbs[nhb].n=0; nhb++; }
                if (k2<MAXHB) hbs[k2].n++;
            }
            g_scan_active = 0;
        }
        printf("[CODE] Code头命中按 heap-base 分布:\n");
        for (int k2=0; k2<nhb; k2++)
            printf("[CODE]   hb=0x%lx: %ld 个\n", (unsigned long)hbs[k2].hb, hbs[k2].n);
    }
    for (int i=0;i<nhead;i++) {
        printf("[CODE] head#%d @0x%lx\n", i+1, (unsigned long)head_hit[i]);
        dump_mem("CODE_OBJ", head_hit[i], 0x40);
    }
    for (int i=0;i<npc;i++) {
        printf("[CODE] pc#%d @0x%lx\n", i+1, (unsigned long)pc_hit[i]);
        dump_mem("PC_CTX", pc_hit[i]-0x10, 0x30);
    }
    printf("[CODE] ===== 判定结束 =====\n");
}


/* ===== 决定性实验：直接调用 ReversePc::Lookup(group, pc, false) =====
 * 符号 _ZN4dart9ReversePc6LookupEPNS_12IsolateGroupEmb = 0x955dbc (LOCAL)
 * 签名: CodePtr Lookup(IsolateGroup* group, uword pc, bool is_required=false)
 * 返回压缩 CodePtr（高32=heap base 相关），0/null 表示查不到。
 * 用已知落在 instr image 内的 PC 调用，验证 PC→Code 数据链是否可用。
 */
typedef uintptr_t (*ReversePcLookup_fn)(uintptr_t, uintptr_t, bool);
/* __emutls_get_address: void* (*)(void* wrapper) —— wrapper = bias_flutter+0xaea888 */
typedef void* (*EmutlsGetAddr_fn)(void*);
static void reverse_pc_probe(void) {
    parse_maps();
    uintptr_t fn = g_bias_flutter + FAEE_REVERSE_PC_ADDR;
    Dart_Isolate iso = FN(S_CUR_ISO, Dart_CurrentIsolate_fn)();
    if (!iso) { printf("[RPC] 无 current isolate\n"); return; }
    uintptr_t group = untag(*(uintptr_t*)(untag((uintptr_t)iso) + 0x38));
    printf("[RPC] Lookup=0x%lx group(iso+0x38)=0x%lx\n", (unsigned long)fn, (unsigned long)group);

    /* 复现 EndInstructions 用的 IsolateGroup::Current()：TLS -> [+0x680] */
    if (getenv("FAEE_TLS_PROBE")) {
        EmutlsGetAddr_fn emu = (EmutlsGetAddr_fn)(g_bias_flutter + FAEE_EMUTLS_GET_ADDR);
        void* wrapper = (void*)(g_bias_flutter + FAEE_EMUTLS_WRAPPER_ADDR);
        uintptr_t tls_block = (uintptr_t)emu(wrapper);
        printf("[RPC] emutls block=0x%lx\n", (unsigned long)tls_block);
        dump_mem("TLSBLK", tls_block, 0x20);
        if (tls_block) {
            uintptr_t tls_base = *(uintptr_t*)tls_block;
            printf("[RPC] tls_base=0x%lx\n", (unsigned long)tls_base);
            if (tls_base) {
                uintptr_t cur_group = untag(*(uintptr_t*)(tls_base + 0x680));
                printf("[RPC] IsolateGroup::Current()=0x%lx %s\n",
                       (unsigned long)cur_group,
                       cur_group == group ? "== iso+0x38" : "<<< 与 iso+0x38 不同!");
                if (is_readable(cur_group + 0x28)) {
                    uintptr_t cur_store = untag(*(uintptr_t*)(cur_group + 0x20));
                    printf("[RPC] current group ObjectStore=0x%lx\n", (unsigned long)cur_store);
                    if (is_readable(cur_store + 0x808)) {
                        printf("[RPC] current OS+0x800=0x%lx\n",
                               (unsigned long)*(uintptr_t*)(cur_store + 0x800));
                    }
                }
            }
        }
    }
    /* dump group 头部 —— ReversePc::Lookup 读 group+0x10 的压缩指针 */
    printf("[RPC] group(raw-1)=0x%lx\n", (unsigned long)(group - 1));
    dump_mem("RPC_GROUP", group - 1, 0x40);
    dump_mem("GROUP_RAW", group, 0x40);
    /* 用 group+0x10 的完整 64 位值（去 b4000 tag）直接访问，验证是否可读 */
    {
        uintptr_t raw10 = *(uintptr_t*)(group + 0x10);
        uintptr_t direct10 = untag(raw10);
        printf("[RPC] group+0x10 raw=0x%lx untag=0x%lx readable=%d\n",
               (unsigned long)raw10, (unsigned long)direct10, is_readable(direct10));
        if (is_readable(direct10)) dump_mem("G10_DIRECT", direct10, 0x20);
    }
    {
        uint32_t g10 = *(uint32_t*)(group - 1 + 0x10);
        printf("[RPC] group+0x10 (u32)=0x%08x  heapbase=0x%lx -> 0x%lx\n",
               g10, (unsigned long)((group-1) & 0xffffffff00000000ULL),
               (unsigned long)((((group-1) & 0xffffffff00000000ULL) | g10) + 0xf));
    }
    /* 检查 instructions_tables_ 指向的对象是否可读 */
    if (getenv("FAEE_TABLE_DUMP")) {
        uintptr_t store = untag(*(uintptr_t*)(group + 0x20));
        uintptr_t tbl = untag(*(uintptr_t*)(store + 0x800));
        printf("[RPC] tables ptr=0x%lx readable=%d\n", (unsigned long)tbl, is_readable(tbl));
        dump_mem("TABLE", tbl, 0x40);
        /* 试下一个字段：vm isolate group 的 tables 无法直接取，先看 store 附近有无其他候选 */
        for (int off = 0x7d0; off <= 0x820; off += 8) {
            uint32_t v = *(uint32_t*)(store + off);
            if (is_readable(untag(v)) && (v & 3) == 1)
                printf("[RPC] OS+0x%03x=0x%08x -> 0x%lx readable\n", off, v, (unsigned long)untag(v));
        }
    }
    /* 探测 PC：VM instr + 若干偏移、ISO instr + 若干偏移、以及崩溃点 0x6b3fe4 */
    uintptr_t pcs[] = {
        g_vm_instr + 0x40, g_vm_instr + 0x1000, g_vm_instr + 0x13fe4,
        g_vm_instr + 0x8000,
        g_iso_instr + 0x40, g_iso_instr + 0x1000, g_iso_instr + 0x50000,
        g_iso_instr + 0x700000,
    };
    ReversePcLookup_fn lookup = (ReversePcLookup_fn)fn;
    if (getenv("FAEE_LOOKUP_ALL"))
    for (unsigned i = 0; i < sizeof(pcs)/sizeof(pcs[0]); i++) {
        uintptr_t r = lookup(group, pcs[i], false);
        printf("[RPC] pc=0x%lx -> CodePtr=0x%lx %s\n",
               (unsigned long)pcs[i], (unsigned long)r,
               r ? "" : "<<< NULL（表查不到）");
    }
    /* 用 raw（带 b4 tag）group 试 —— Dart 堆对象地址形如 b4000071... */
    if (getenv("FAEE_LOOKUP_RAW")) {
        uintptr_t raw_group = *(uintptr_t*)(untag((uintptr_t)iso) + 0x38);
        printf("[RPC] raw_group=0x%lx\n", (unsigned long)raw_group);
        uintptr_t r = lookup(raw_group, g_vm_instr + 0x1000, false);
        printf("[RPC] RAW Lookup -> 0x%lx\n", (unsigned long)r);
    }
    /* ===== 实验：把 ObjectStore+0x800 强制写为压缩 null，看 Lookup 是否优雅返回 =====
     * 若崩溃消失且返回 0，则证明根因就是 instructions_tables_ 字段损坏。
     * 压缩 null = 0x00008081（OS+0x7D0 dump 中反复出现 heap_base|0x8081）
     */
    if (getenv("FAEE_NULL_TABLES")) {
        uintptr_t store = untag(*(uintptr_t*)(group + 0x20));
        printf("[RPC] 强制 OS+0x800 = 压缩null(0x8081), 原值=0x%lx\n",
               (unsigned long)*(uintptr_t*)(store + 0x800));
        *(uint32_t*)(store + 0x800) = 0x00008081u;
        uintptr_t r = lookup(group, g_vm_instr + 0x1000, false);
        printf("[RPC] 写null后 Lookup -> 0x%lx %s\n", (unsigned long)r,
               r ? "<<< 仍非null" : "<<< 优雅返回null（根因确认）");
    }
}

static void scan_memory(void) {
    parse_maps();
    printf("[DIAG] 可读区域 %d 个 (跳过 %d)\n", g_nregs, g_skipped);
    printf("[DIAG] 期望范围: VM_INSTR=[0x%lx,0x%lx) ISO_INSTR=[0x%lx,0x%lx)\n",
           (unsigned long)g_vm_instr, (unsigned long)(g_vm_instr + g_vm_instr_sz),
           (unsigned long)g_iso_instr, (unsigned long)(g_iso_instr + g_iso_instr_sz));
    printf("[DIAG]           VM_DATA=[0x%lx,0x%lx) ISO_DATA=[0x%lx,0x%lx)\n",
           (unsigned long)g_vm_data, (unsigned long)(g_vm_data + g_vm_data_sz),
           (unsigned long)g_iso_data, (unsigned long)(g_iso_data + g_iso_data_sz));

    /* v6 双布局扫描：A=压缩指针(code_objects@+4,len@+8,rod@+0x10,
     * spc@+0x18,epc@+0x20)；B=len@+0x10,rod@+0x18,spc@+0x20,epc@+0x28 */
    int n_iso = 0, n_vm = 0, n_iso_r = 0, n_vm_r = 0, n_dataref = 0;
    uintptr_t iso_end = g_iso_instr + g_iso_instr_sz;
    uintptr_t vm_end = g_vm_instr + g_vm_instr_sz;
    uintptr_t dataref_addrs[8] = {0};

    for (int r = 0; r < g_nregs; r++) {
        if (!g_regs[r].w) continue;
        uintptr_t s0 = g_regs[r].start, e0 = g_regs[r].end;
        if (e0 - s0 > 512u * 1024 * 1024) continue;
        for (uintptr_t p = (s0 + 7) & ~(uintptr_t)7; p + 0x30 <= e0; p += 8) {
            uint64_t* q = (uint64_t*)p;
            if (q[0] >= g_iso_data && q[0] < g_iso_data + g_iso_data_sz) {
                if (n_dataref < 8) dataref_addrs[n_dataref] = p;
                n_dataref++;
            }
            for (int lay = 0; lay < 2; lay++) {
                int k = lay ? 2 : 1;
                uintptr_t len = q[k], rod = q[k+1], spc = q[k+2], epc = q[k+3];
                if (!(len > 0 && len < 0x1000000)) continue;
                if (!(spc >= g_iso_instr && spc < g_iso_instr + 0x1000)) continue;
                if (!(epc > spc && epc <= iso_end + 0x1000)) continue;
                if (rod >= g_iso_data && rod < g_iso_data + g_iso_data_sz) {
                    n_iso++;
                    if (n_iso <= 6) dump_table_hit(lay ? "ISO-B" : "ISO-A", p);
                }
            }
            /* 宽松兜底：只看 spc/epc 落在 instr image（布局A 假设） */
            uintptr_t spc = q[3], epc = q[4];
            if (spc >= g_iso_instr && spc < g_iso_instr + 0x1000 &&
                epc > spc && epc <= iso_end + 0x1000) {
                n_iso_r++;
                if (n_iso_r <= 3)
                    printf("[DIAG] ISO(宽松) @0x%lx: q=[%lx %lx %lx %lx %lx %lx]\n",
                           (unsigned long)p, (unsigned long)q[0], (unsigned long)q[1],
                           (unsigned long)q[2], (unsigned long)q[3],
                           (unsigned long)q[4], (unsigned long)q[5]);
            }
            if (spc >= g_vm_instr && spc < g_vm_instr + 0x1000 &&
                epc > spc && epc <= vm_end + 0x1000) {
                n_vm_r++;
                if (n_vm_r <= 3)
                    printf("[DIAG] VM(宽松) @0x%lx: q=[%lx %lx %lx %lx %lx %lx]\n",
                           (unsigned long)p, (unsigned long)q[0], (unsigned long)q[1],
                           (unsigned long)q[2], (unsigned long)q[3],
                           (unsigned long)q[4], (unsigned long)q[5]);
            }
        }
    }
    /* v7 指针值搜索：直接找 u64 == 期望 start_pc / rodata_，绕开布局假设 */
    {
        uintptr_t want[2] = { g_iso_instr + 0x40, g_iso_rodata };
        const char* wn[2] = { "start_pc(iso_instr+0x40)", "rodata_(RO+0x50)" };
        int hit[2] = {0, 0};
        for (int w = 0; w < 2; w++) {
            if (!want[w]) continue;
            for (int r = 0; r < g_nregs && hit[w] < 3; r++) {
                if (!g_regs[r].w) continue;
                uintptr_t st = g_regs[r].start, en = g_regs[r].end;
                if (en - st > 512u * 1024 * 1024) continue;
                for (uintptr_t p = (st + 7) & ~(uintptr_t)7; p + 8 <= en; p += 8) {
                    if (*(uintptr_t*)p != want[w]) continue;
                    hit[w]++;
                    printf("[DIAG] PTRHIT %s @0x%lx: [-2..+4]=", wn[w],
                           (unsigned long)p);
                    for (int k = -2; k <= 4; k++) {
                        uintptr_t a = p + k * 8;
                        printf("%s%lx", k == -2 ? "" : " ",
                               (a >= st && a + 8 <= en) ? *(uintptr_t*)a : 0UL);
                    }
                    printf("\n");
                    if (w == 1) {
                        char tag[32];
                        snprintf(tag, sizeof(tag), "hit%d", hit[w]);
                        dump_mem(tag, p - 0x40, 0x80);
                    }
                }
            }
            printf("[DIAG] PTRHIT %s 命中=%d\n", wn[w], hit[w]);
        }
    }
    printf("[DIAG] 扫描完成: ISO表=%d VM表=%d ISO宽松=%d VM宽松=%d 指向ISO_DATA的u64=%d\n",
           n_iso, n_vm, n_iso_r, n_vm_r, n_dataref);
    for (int i = 0; i < 8 && dataref_addrs[i]; i++) {
        uintptr_t a = dataref_addrs[i];
        printf("[DIAG] dataref[%d] @0x%lx: 值=0x%lx (ISO_DATA+0x%lx)\n", i,
               (unsigned long)a, (unsigned long)*(uint64_t*)a,
               (unsigned long)(*(uint64_t*)a - g_iso_data));
    }
}

/* ---- BSS 补丁：engine 在读快照时调 BSS::Initialize 写 3 个 DLRT 槽，
 * FAEE 流程未走该路径（实测槽全 0）。bss_offset 从 InstructionsSection
 * 对象（image+0x40）的 +0x10 字段读取（实测与 ELF RW 段边界吻合）。 ---- */
static void patch_bss(void) {
    parse_maps();
    uintptr_t img[2] = { g_vm_instr, g_iso_instr };
    const char* nm[2] = { "VM", "ISO" };
    for (int i = 0; i < 2; i++) {
        uintptr_t isec = img[i] + 0x40;
        uintptr_t bss_off = *(uintptr_t*)(isec + 0x10);
        uintptr_t bss = img[i] + bss_off;
        printf("[FAEE] BSS(%s): bss_offset=0x%lx bss=0x%lx\n", nm[i],
               (unsigned long)bss_off, (unsigned long)bss);
        if (!is_writable(bss) || !is_writable(bss + 23)) {
            printf("[FAEE-FAIL] BSS(%s) 不可写，跳过\n", nm[i]);
            continue;
        }
        for (int j = 0; j < 3; j++) {
            uintptr_t old = *(uintptr_t*)(bss + j * 8);
            *(uintptr_t*)(bss + j * 8) = g_bias_flutter + DLRT_ADDR[j];
            printf("[FAEE]   slot[%d] 0x%lx -> 0x%lx\n", j,
                   (unsigned long)old, (unsigned long)(g_bias_flutter + DLRT_ADDR[j]));
        }
    }
}


/* ---- 崩溃点归属: ReversePc::Lookup(group, pc) -> CodePtr -> owner Function 名 ---- */
static uintptr_t g_rpc_group = 0;   /* e6 进入 scope 后由 main 填 */
static uintptr_t g_rpc_nul = 0;     /* 压缩 null 完整指针 */
typedef uintptr_t (*ReversePcLookup_fn)(uintptr_t, uintptr_t, bool);
static int rpc_read_string(uintptr_t base, uint32_t c, char* out, int outsz);
static void resolve_pc_to_name(uintptr_t pc, const char* tag) {
    if (!g_rpc_group) return;
    g_scan_active = 1;
    if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; return; }
    ReversePcLookup_fn lookup = (ReversePcLookup_fn)(g_bias_flutter + FAEE_REVERSE_PC_ADDR);
    uintptr_t r = lookup(g_rpc_group, pc, false);
    char buf[320];
    int n;
    if (!r) {
        n = snprintf(buf, sizeof(buf), "[SEGV] %s pc=0x%lx -> Code=NULL\n", tag, (unsigned long)pc);
        write(1, buf, n);
        return;
    }
    uintptr_t base = g_rpc_nul & 0xFFFFFFFF00000000ULL;
    uintptr_t cu = (base | r) - 1;   /* Code 对象 */
    n = snprintf(buf, sizeof(buf), "[SEGV] %s pc=0x%lx -> Code=0x%lx pool=0x%lx\n", tag,
                 (unsigned long)pc, (unsigned long)r, (unsigned long)*(uintptr_t*)(cu + 0x28));
    write(1, buf, n);
    /* Code.owner: 在 +0x30..+0x44 找压缩指针 -> cid=7 Function -> 打名字/入口 */
    for (int off = 0x30; off <= 0x44; off += 4) {
        uint32_t v = *(uint32_t*)(cu + off);
        if (!(v & 1)) continue;
        uintptr_t ou = (base | v) - 1;
        if (!is_readable(ou) || !is_readable(ou + 0x40)) continue;
        if ((((*(uint32_t*)ou >> 12) & 0xFFFFF) != 7)) continue;
        char nm[128];
        if (rpc_read_string(base, *(uint32_t*)(ou + 0x18), nm, sizeof(nm)) >= 0) {
            n = snprintf(buf, sizeof(buf),
                "[SEGV]   owner(Function)@+%x name=\"%s\" entry=0x%lx\n",
                off, nm, (unsigned long)*(uintptr_t*)(ou + 8));
            write(1, buf, n);
        }
    }
    g_scan_active = 0;
}

static void segv_handler(int sig, siginfo_t* si, void* uc) {
    /* 扫描期间的 SEGV（未提交页等）：跳过当前区域继续 */
    if (g_scan_active) {
        g_scan_active = 0;
        siglongjmp(g_scan_jmp, 1);
    }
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
    dump_mem("[SEGV] code@pc-0x20", c->uc_mcontext.pc - 0x20, 0x30);
    dump_mem("[SEGV] code@lr-0x70", c->uc_mcontext.regs[30] - 0x70, 0x90);
    {   /* lr-4 处应为 bl 指令: 解出直接调用目标并解析归属 */
        uint32_t blw = *(volatile uint32_t*)(c->uc_mcontext.regs[30] - 4);
        if ((blw & 0xFC000000u) == 0x94000000u) {
            int32_t imm = (int32_t)(blw << 6) >> 6;   /* 符号扩展 imm26 */
            uintptr_t callee = c->uc_mcontext.regs[30] - 4 + (uintptr_t)imm * 4;
            char buf[128]; int n = snprintf(buf, sizeof(buf),
                "[SEGV] bl@lr-4 -> callee=0x%lx\n", (unsigned long)callee);
            write(1, buf, n);
            dump_mem("[SEGV] code@callee-0x10", callee - 0x10, 0x50);
            resolve_pc_to_name(callee, "callee");
        }
        resolve_pc_to_name(c->uc_mcontext.pc, "fault");
    }
    {   /* pc/lr 所在 maps 区段（含文件路径） */
        FILE* mf = fopen("/proc/self/maps", "r");
        if (mf) {
            char line[512];
            uintptr_t want[2] = { c->uc_mcontext.pc, c->uc_mcontext.regs[30] };
            const char* wn[2] = { "pc", "lr" };
            for (int k = 0; k < 2; k++) {
                fseek(mf, 0, SEEK_SET);
                while (fgets(line, sizeof(line), mf)) {
                    uintptr_t s, e; char perms[8], path[384]; path[0] = 0;
                    if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %383s", &s, &e, perms, path) < 3) continue;
                    if (want[k] >= s && want[k] < e) {
                        n = snprintf(buf, sizeof(buf), "[SEGV] %s=0x%lx -> %s%s\n", wn[k],
                            (unsigned long)want[k], path,
                            (perms[1] == 'x') ? " [exec]" : "");
                        write(1, buf, n);
                        break;
                    }
                }
            }
            fclose(mf);
        }
    }
    n = snprintf(buf, sizeof(buf), "[SEGV] exit\n");
    write(1, buf, n);
    _exit(88);
}
/* ================= 诊断段结束 ================= */

/* ==== E25SNAP: SIGTRAP 现场捕获 ====
 * g_snap_regs[0]=x21(DISPATCH) [1]=x26(THR) [2]=x27(PP) [3]=x15(SP)
 * 用 siglongjmp 逃出 handler(Dart VM 栈已因 brk 暂停,不会继续业务)。 */
static sigjmp_buf* g_snap_jmp = NULL;
static volatile uintptr_t g_snap_regs[4] = {0,0,0,0};
static volatile uintptr_t g_snap_all[31] = {0};
static volatile uintptr_t g_tpidr_el0 = 0;
/* E34: 卡点现场栈窗口。handler 里不能用 dump_span_zeros(会 fwrite),
 * 但 g_regs/maps 已解析,可直接逐 16B 读进静态 buffer,siglongjmp 后落盘。 */
#define SNAP_STACK_LEN 0x2000
static unsigned char g_snap_stack[SNAP_STACK_LEN];
static uintptr_t g_snap_stack_base = 0;
/* Dart AOT 用 x15 作 SP,与物理 sp 不同；在 Dart 函数入口下断时必须单独抓 x15 栈窗口。 */
static unsigned char g_dart_stack[SNAP_STACK_LEN];
static uintptr_t g_dart_stack_base = 0;
static uintptr_t g_snap_pc = 0;
/* E34: 卡点寄存器指向的堆对象窗口。x9/x1/x8 常指向 heap 内 Dart 对象,
 * handler 里按 g_heap_base 判定并 dump 各自 ±0x100 窗口,落盘供回放重建。 */
static uintptr_t g_heap_base = 0;
#define SNAP_HEAPOBJ_LEN 0x300
static unsigned char g_snap_heapobjs[31][SNAP_HEAPOBJ_LEN];
static uintptr_t g_snap_heapobj_bases[31];
static size_t g_snap_heapobj_count = 0;
static void snap_trap_handler(int sig, siginfo_t* si, void* uc) {
    ucontext_t* c = (ucontext_t*)uc;
    g_snap_pc = (uintptr_t)c->uc_mcontext.pc;
    for (int i = 0; i < 31; i++) g_snap_all[i] = (uintptr_t)c->uc_mcontext.regs[i];
    /* E34: dump 物理 SP 附近的栈窗口,偏移 -0x400..+0x1C00。
     * 真机卡点 x0 常指向 SP+0x1c0 附近的栈对象(e.g. trap_meta x0-sp=0x1c0)。 */
    {
        uintptr_t sp = (uintptr_t)c->uc_mcontext.sp;
        g_snap_stack_base = sp - 0x400;
        unsigned char zero[16] = {0};
        for (size_t off = 0; off < SNAP_STACK_LEN; off += 16) {
            uintptr_t a = g_snap_stack_base + off;
            const unsigned char* src =
                (is_readable(a) && is_readable(a + 15))
                ? (const unsigned char*)a : zero;
            for (int j = 0; j < 16; j++) g_snap_stack[off + j] = src[j];
        }
        /* U9: Dart 栈窗口(x15)。C++ helper 卡点时 x15 被复用,这里仅在其
         * 指向可读内存时抓取,历史 ddg/E34 快照行为不变。 */
        {
            uintptr_t dsp = (uintptr_t)c->uc_mcontext.regs[15];
            if (dsp && is_readable(dsp) && is_readable(dsp + 7)) {
                g_dart_stack_base = dsp - 0x400;
                for (size_t off = 0; off < SNAP_STACK_LEN; off += 16) {
                    uintptr_t a = g_dart_stack_base + off;
                    const unsigned char* src =
                        (is_readable(a) && is_readable(a + 15))
                        ? (const unsigned char*)a : zero;
                    for (int j = 0; j < 16; j++) g_dart_stack[off + j] = src[j];
                }
            }
        }
        /* E34: 对每个落在 heap 内的寄存器值, dump 一个对象窗口 */
        g_snap_heapobj_count = 0;
        if (g_heap_base) {
            for (int i = 0; i < 31 && g_snap_heapobj_count < 31; i++) {
                uintptr_t raw = g_snap_all[i];
                uintptr_t obj = raw & 0x00FFFFFFFFFFFFFFULL;  /* 去 MTE tag */
                if (!raw || obj < g_heap_base || obj >= g_heap_base + 0x100000000ULL) continue;
                uintptr_t base = obj - 0x100;   /* 对象起点前留 0x100 */
                if (!is_readable(base) || !is_readable(base + SNAP_HEAPOBJ_LEN - 1)) continue;
                for (size_t off = 0; off < SNAP_HEAPOBJ_LEN; off += 16) {
                    uintptr_t a = base + off;
                    const unsigned char* src =
                        (is_readable(a) && is_readable(a + 15))
                        ? (const unsigned char*)a : zero;
                    for (int j = 0; j < 16; j++)
                        g_snap_heapobjs[g_snap_heapobj_count][off + j] = src[j];
                }
                g_snap_heapobj_bases[g_snap_heapobj_count] = base;
                g_snap_heapobj_count++;
            }
        }
    }
    /* libruntime 的 Dart_Thread::Current() 走 mrs TPIDR_EL0。
     * ucontext 不含该系统寄存器,在信号处理器所在线程直接读。 */
    uintptr_t tls = 0;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(tls));
    g_tpidr_el0 = tls;
    g_snap_regs[0] = g_snap_all[21];
    g_snap_regs[1] = g_snap_all[26];
    g_snap_regs[2] = g_snap_all[27];
    g_snap_regs[3] = (uintptr_t)c->uc_mcontext.sp;
    char buf[160];
    int n = snprintf(buf, sizeof(buf), "[E25SNAP] TRAP pc=0x%lx x21=0x%lx x26=0x%lx x27=0x%lx\n",
                     (unsigned long)c->uc_mcontext.pc,
                     (unsigned long)g_snap_regs[0], (unsigned long)g_snap_regs[1],
                     (unsigned long)g_snap_regs[2]);
    write(1, buf, n);
    if (g_snap_jmp) siglongjmp(*g_snap_jmp, 1);
}

/* 逐 16B dump 一段内存;不可读页填 0,保证离线文件定长。 */
static void dump_span_zeros(const char* dir, const char* name,
                            uintptr_t base, size_t len) {
    char fpath[512]; snprintf(fpath, sizeof(fpath), "%s/%s", dir, name);
    FILE* fp = fopen(fpath, "wb");
    unsigned char zero[16] = {0};
    for (size_t off = 0; off < len; off += 16) {
        const unsigned char* src =
            (base && is_readable(base + off) && is_readable(base + off + 15))
            ? (const unsigned char*)(base + off) : zero;
        if (fp) fwrite(src, 1, 16, fp);
    }
    if (fp) { fclose(fp); printf("[E25SNAP] WROTE %s (%zu bytes)\n", fpath, len); }
}

/* 扫描 libflutter RW 段中的 Android MTE tagged native 指针(0xb4..),
 * 把每个目标页窗口写成独立快照。这样运行时全局指针闭包不用逐个手补。 */
static void dump_rw_tagged_targets(const char* dir, uintptr_t region_base,
                                   size_t region_len, uintptr_t* bases,
                                   size_t* lens, int* count, int cap) {
    for (size_t off = 0; off + 8 <= region_len; off += 8) {
        uintptr_t p = region_base + off;
        if (!is_readable(p) || !is_readable(p + 7)) continue;
        uintptr_t raw = *(volatile uintptr_t*)p;
        if ((raw >> 56) != 0xB4) continue;
        uintptr_t untag = raw & 0x00FFFFFFFFFFFFFFULL;
        if (!untag || !is_readable(untag) || !is_readable(untag + 0x100 + 7)) continue;
        uintptr_t base = (untag - 0x1000) & ~((uintptr_t)0xFFF);
        int seen = 0;
        for (int i = 0; i < *count; i++) if (bases[i] == base) { seen = 1; break; }
        if (seen || *count >= cap) continue;
        char name[64]; snprintf(name, sizeof(name), "e25_rwptr%02d.bin", *count);
        dump_span_zeros(dir, name, base, 0x8000);
        bases[*count] = base;
        lens[*count] = 0x8000;
        (*count)++;
    }
}

/* U9 跨设备补强：一级 rwptr 页里还会保存第二层 0xb4.. tagged 指针，
 * 旧设备恰好一级闭包覆盖目标页，新设备(Pixel 6)需要两级才覆盖 Dart
 * handle/线程页。这里对已 dump 的窗口再做有限轮闭包，不修改一级窗口。 */
static void dump_tagged_targets_from_windows(const char* dir,
                                             uintptr_t* src_bases,
                                             size_t* src_lens, int src_count,
                                             uintptr_t* bases, size_t* lens,
                                             int* count, int cap) {
    for (int round = 0; round < 2; round++) {
        int added = 0;
        for (int i = 0; i < src_count && *count < cap; i++) {
            uintptr_t b = src_bases[i];
            size_t len = src_lens[i];
            if (!b || !len || !is_readable(b)) continue;
            for (size_t off = 0; off + 8 <= len && *count < cap; off += 8) {
                uintptr_t p = b + off;
                if (!is_readable(p) || !is_readable(p + 7)) continue;
                uintptr_t raw = *(volatile uintptr_t*)p;
                if ((raw >> 56) != 0xB4) continue;
                uintptr_t untag = raw & 0x00FFFFFFFFFFFFFFULL;
                if (!untag || !is_readable(untag) ||
                    !is_readable(untag + 0x100 + 7)) continue;
                uintptr_t base = (untag - 0x1000) & ~((uintptr_t)0xFFF);
                int seen = 0;
                for (int j = 0; j < *count; j++)
                    if (bases[j] == base) { seen = 1; break; }
                if (seen) continue;
                char name[64]; snprintf(name, sizeof(name),
                                        "e25_rwptr%02d.bin", *count);
                dump_span_zeros(dir, name, base, 0x8000);
                bases[*count] = base;
                lens[*count] = 0x8000;
                (*count)++;
                added++;
            }
        }
        printf("[E25SNAP] RW_TAGGED_CLOSURE round=%d added=%d total=%d\n",
               round, added, *count);
        if (!added) break;
        src_count = *count;   /* 下一轮扫描本轮新增窗口 */
    }
}

/* ==== E26GRAPH: 从 PP 槽 dump 直接引用的堆对象 ====
 * 对象头(Dart 3.10.8 arm64 compressed pointer):
 *   tags bits[7:0]   = barrier/GC 标志
 *   tags bits[11:8]  = size_tag,对象大小 = size_tag * 16 字节
 *   tags bits[31:12] = cid (20 位)
 * size_tag==0 说明对象大小超出 240 字节(变长对象),此处只对已知
 * OneByteString(cid=94)/TwoByteString(cid=95) 按 length 字段推算;
 * 其余对象落 fallback 窗口 0x100 字节并置 flags bit1,离线如实标注。
 *
 * 二进制记录 e26_objects.bin,每条:
 *   <Q addr><I cid><I size_tag><I size><I flags><Q offset><Q reserved>
 *   后接 size 字节对象原始内存。offset 是本记录在数据文件中的起始偏移。
 */
typedef struct {
    uint64_t addr;
    uint32_t cid;
    uint32_t size_tag;
    uint32_t size;
    uint32_t flags;
    uint64_t offset;
    uint64_t reserved;
} e26_rec_t;

static int cmp_uptr(const void* a, const void* b) {
    uintptr_t x = *(const uintptr_t*)a, y = *(const uintptr_t*)b;
    return (x > y) - (x < y);
}

/* E28:对象大小推断(供 BFS 扫描字段用),与 dump 主循环共用规则 */
static uint32_t e28_infer_size(uintptr_t obj, uint32_t* cid_out,
                               uint32_t* tag_out, uint32_t* flags_out) {
    uint32_t tags = *(volatile uint32_t*)obj;
    uint32_t cid = (tags >> 12) & 0xFFFFFu;
    uint32_t size_tag = (tags >> 8) & 0xFu;
    uint32_t size = size_tag ? size_tag * 16 : 0;
    uint32_t flags = size ? 0 : 2;   /* 0=exact, 2=fallback */
    if (!size && (cid == 94 || cid == 95) && is_readable(obj + 8)) {
        int32_t smi = (int32_t)*(volatile uint32_t*)(obj + 8);
        int32_t len = smi >> 1;
        if (len >= 0 && len < 65536) {
            uint64_t nbytes = cid == 94 ? (uint64_t)len : (uint64_t)len * 2;
            size = (uint32_t)(16 + ((nbytes + 15) & ~((uint64_t)15)));
            flags = 1;
        }
    }
    if (!size) size = 0x100;
    if (size > 0x10000) size = 0x10000;
    *cid_out = cid; *tag_out = size_tag; *flags_out = flags;
    return size;
}

static int dump_pp_object_graph(const char* dir, uintptr_t pp,
                                uintptr_t hb, uintptr_t thr) {
    const size_t pp_len = 0x20000;
    const size_t nslots = pp_len / 8;
    const uintptr_t heap_span = 0x100000000ULL;
    const uint32_t FLAG_TAG_EXACT = 0;
    const uint32_t FLAG_STRING_INFERRED = 1;
    const uint32_t FLAG_FALLBACK_WINDOW = 2;

    if (!pp || !is_readable(pp)) {
        printf("[E26-FAIL] PP 不可读 0x%lx\n", (unsigned long)pp);
        return 1;
    }

    /* E28:对象队列 + 已见集合,做字段引用传递闭包(BFS) */
    size_t cap = nslots + 4096;
    uintptr_t* addrs = (uintptr_t*)malloc(cap * sizeof(uintptr_t));
    if (!addrs) {
        printf("[E26-FAIL] malloc 失败\n");
        return 1;
    }

    size_t tagged_slots = 0, n = 0;
    for (size_t i = 0; i < nslots; i++) {
        uint64_t v = *(volatile uint64_t*)(pp + i * 8);
        if (!(v & 1)) continue;
        tagged_slots++;
        uintptr_t obj = (uintptr_t)(v & ~1ULL);
        if (hb && (obj < hb || obj >= hb + heap_span)) continue;
        if (!is_readable(obj) || !is_readable(obj + 8)) continue;
        addrs[n++] = obj;
    }

    /* BFS:扫描每个对象的字段,把新的 tagged heap 引用对象加入队列 */
    size_t head = 0, closure_added = 0;
    while (head < n) {
        uintptr_t obj = addrs[head++];
        uint32_t cid, tag, flags;
        uint32_t size = e28_infer_size(obj, &cid, &tag, &flags);
        if (cid == 94 || cid == 95) continue;   /* 字符串 body 非指针 */
        for (uint32_t off = 8; off + 8 <= size; off += 8) {
            uint64_t v = *(volatile uint64_t*)(obj + off);
            if (!(v & 1)) continue;
            uintptr_t ref = (uintptr_t)(v & ~1ULL);
            if (hb && (ref < hb || ref >= hb + heap_span)) continue;
            if (!is_readable(ref) || !is_readable(ref + 8)) continue;
            /* 线性查重(9200 量级可接受) */
            int seen = 0;
            for (size_t k = 0; k < n; k++) if (addrs[k] == ref) { seen = 1; break; }
            if (seen) continue;
            if (n >= cap) {
                cap *= 2;
                uintptr_t* nd = (uintptr_t*)realloc(addrs, cap * sizeof(uintptr_t));
                if (!nd) break;
                addrs = nd;
            }
            addrs[n++] = ref;
            closure_added++;
        }
        /* E31c: Dart 对象的 code/function 字段是 32-bit 压缩堆指针。
         * 注意 x2 带低 bit tag,ldur [x2,#0x13] 实际落在对象基址 +0x14,
         * 所以从对象基址看偏移是 4 对齐的。上面的 8 字节 tagged BFS 抓不到它。 */
        if ((cid == 7 || cid == 11) && size >= 0x17) {
            for (uint32_t off = 4; off + 4 <= size; off += 4) {
                uint32_t cp = *(volatile uint32_t*)(obj + off);
                if (!(cp & 1)) continue;
                uintptr_t ref = hb | (uintptr_t)(cp & ~1u);
                if (!is_readable(ref) || !is_readable(ref + 8)) continue;
                int seen = 0;
                for (size_t k = 0; k < n; k++) if (addrs[k] == ref) { seen = 1; break; }
                if (seen) continue;
                if (n >= cap) {
                    cap *= 2;
                    uintptr_t* nd = (uintptr_t*)realloc(addrs, cap * sizeof(uintptr_t));
                    if (!nd) break;
                    addrs = nd;
                }
                addrs[n++] = ref;
                closure_added++;
            }
        }
    }
    qsort(addrs, n, sizeof(uintptr_t), cmp_uptr);

    char objpath[512], idxpath[512], metapath[512];
    snprintf(objpath, sizeof(objpath), "%s/e26_objects.bin", dir);
    snprintf(idxpath, sizeof(idxpath), "%s/e26_index.tsv", dir);
    snprintf(metapath, sizeof(metapath), "%s/e26_meta.txt", dir);

    FILE* fobj = fopen(objpath, "wb");
    FILE* fidx = fopen(idxpath, "w");
    if (!fobj || !fidx) {
        printf("[E26-FAIL] 无法写 %s / %s\n", objpath, idxpath);
        if (fobj) fclose(fobj);
        if (fidx) fclose(fidx);
        free(addrs);
        return 1;
    }
    if (fidx) fprintf(fidx, "addr\tcid\tsize_tag\tsize\tflags\toffset\n");

    size_t dumped = 0, bytes_total = 0, fallback = 0, inferred = 0;
    uintptr_t max_end = 0;
    for (size_t i = 0; i < n; i++) {
        if (i > 0 && addrs[i] == addrs[i - 1]) continue;
        uintptr_t obj = addrs[i];
        uint32_t cid, size_tag, flags;
        uint32_t size = e28_infer_size(obj, &cid, &size_tag, &flags);
        if (flags == FLAG_FALLBACK_WINDOW) fallback++;
        else if (flags == FLAG_STRING_INFERRED) inferred++;

        e26_rec_t rec;
        memset(&rec, 0, sizeof(rec));
        rec.addr = (uint64_t)obj;
        rec.cid = cid;
        rec.size_tag = size_tag;
        rec.size = size;
        rec.flags = flags;
        rec.offset = (uint64_t)ftell(fobj);
        if (fwrite(&rec, sizeof(rec), 1, fobj) != 1) {
            printf("[E26-FAIL] 写对象记录失败 0x%lx\n", (unsigned long)obj);
            break;
        }

        unsigned char zero[16] = {0};
        for (uint32_t off = 0; off < size; off += 16) {
            uint32_t chunk = (size - off < 16) ? (size - off) : 16;
            const unsigned char* src = zero;
            if (is_readable(obj + off) && is_readable(obj + off + chunk - 1))
                src = (const unsigned char*)(obj + off);
            fwrite(src, 1, chunk, fobj);
        }
        fprintf(fidx, "0x%lx\t%u\t%u\t%u\t%u\t%lu\n",
                (unsigned long)obj, cid, size_tag, size, flags,
                (unsigned long)rec.offset);
        dumped++;
        bytes_total += size;
        if (obj + size > max_end) max_end = obj + size;
    }
    fclose(fobj);
    fclose(fidx);

    FILE* fmeta = fopen(metapath, "w");
    if (fmeta) {
        fprintf(fmeta, "schema=e26.objectgraph/v1\n");
        fprintf(fmeta, "bias_app=0x%lx\n", (unsigned long)g_bias_app);
        fprintf(fmeta, "heap_base=0x%lx\n", (unsigned long)hb);
        fprintf(fmeta, "pp_base=0x%lx\n", (unsigned long)pp);
        fprintf(fmeta, "thr_base=0x%lx\n", (unsigned long)thr);
        fprintf(fmeta, "pp_slots=%zu\n", nslots);
        fprintf(fmeta, "pp_tagged_slots=%zu\n", tagged_slots);
        fprintf(fmeta, "candidate_objects=%zu\n", n);
        fprintf(fmeta, "closure_added=%zu\n", closure_added);
        fprintf(fmeta, "objects_dumped=%zu\n", dumped);
        fprintf(fmeta, "bytes_total=%zu\n", bytes_total);
        fprintf(fmeta, "string_inferred=%zu\n", inferred);
        fprintf(fmeta, "fallback_window=%zu\n", fallback);
        fprintf(fmeta, "max_end=0x%lx\n", (unsigned long)max_end);
        fclose(fmeta);
    }

    printf("[E26GRAPH] PP slots=%zu tagged=%zu unique_readable=%zu dumped=%zu closure_added=%zu\n",
           nslots, tagged_slots, n, dumped, closure_added);
    printf("[E26GRAPH] bytes=%zu string_inferred=%zu fallback=%zu max_end=0x%lx\n",
           bytes_total, inferred, fallback, (unsigned long)max_end);
    printf("[E26GRAPH] WROTE %s / %s / %s\n", objpath, idxpath, metapath);
    free(addrs);
    return 0;
}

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

static int rpc_read_string(uintptr_t base, uint32_t c, char* out, int outsz) {
    if (!(c & 1)) return -1;
    uintptr_t full = base | (uintptr_t)c;
    if (full == g_rpc_nul) return -1;
    uintptr_t u = full - 1;
    if (!is_readable(u) || !is_readable(u + 0x30)) return -1;
    uint32_t tags = *(uint32_t*)u;
    if (((tags >> 12) & 0xFFFFF) != 94) return -1;
    int32_t sl = (int32_t)(*(uint32_t*)(u + 8)) >> 1;
    if (sl < 0 || sl > 4096) return -1;
    int n = (sl < outsz - 1) ? sl : (outsz - 1);
    for (int k = 0; k < n; k++) {
        char ch = ((const char*)(u + 0x10))[k];
        out[k] = (ch >= 32 && ch < 127) ? ch : '?';
    }
    out[n] = 0;
    return n;
}

/* 解压缩指针指向的 OneByteString(cid=94)，失败返回 -1；成功返回长度 */
static int e6_read_string(uintptr_t base, uintptr_t nul, uint32_t c, char* out, int outsz) {
    if (!(c & 1)) return -1;
    uintptr_t full = base | (uintptr_t)c;
    if (full == nul) return -1;
    uintptr_t u = full - 1;
    if (!is_readable(u) || !is_readable(u + 0x30)) return -1;
    uint32_t tags = *(uint32_t*)u;
    if (((tags >> 12) & 0xFFFFF) != 94) return -1;   /* OneByteString */
    int32_t sl = (int32_t)(*(uint32_t*)(u + 8)) >> 1;
    if (sl < 0 || sl > 4096) return -1;
    int n = (sl < outsz - 1) ? sl : (outsz - 1);
    for (int k = 0; k < n; k++) {
        char ch = ((const char*)(u + 0x10))[k];
        out[k] = (ch >= 32 && ch < 127) ? ch : '?';
    }
    out[n] = 0;
    return sl;
}

/* ================= E8: ClassId 常量（Dart 3.11.5 class_id_3115.h 展开核对）=================
 *   cid 5 = Class, 7 = Function, 13 = Library, 16 = WeakSerializationReference,
 *   18 = Code, 50 = FunctionType, 94 = OneByteString, 171 = Null。
 * 交叉校验: host 既有扫描用 cid==7 找 Function / cid==5 找 Class，与本表一致；
 * libflutter.so!Dart_IsLibrary 的机器码 `cmp x,#0xd,lsl #12` 验证 cid==13。 */
#define FAEE_CID_CLASS          5
#define FAEE_CID_FUNCTION       7
#define FAEE_CID_LIBRARY        13
#define FAEE_CID_WSR            16
#define FAEE_CID_CODE           18
#define FAEE_CID_FUNCTIONTYPE   50
#define FAEE_CID_TYPE           49
#define FAEE_CID_TYPEPARAM      52
#define FAEE_CID_TYPEPARAMS     8
#define FAEE_CID_ARRAY          90
#define FAEE_CID_IMMUTABLEARRAY 91
#define FAEE_CID_GROWABLEARRAY  92
#define FAEE_CID_ONEBYTESTRING  94
#define FAEE_CID_NULL           171

/* ---------------------------------------------------------------------------
 * E10.1 精确 FunctionType 签名解析器（纯只读）
 *
 * 权威布局（Dart 3.11.5 host/ref/raw_object_3115.h）：
 *   UntaggedObject          : +0x00 tags_(8)
 *   UntaggedAbstractType    : +0x08 type_test_stub_entry_point_(8)
 *                             +0x10 flags_(4) +0x14 padding_(4)
 *                             +0x18 type_test_stub(4) +0x1c hash(4)
 *   UntaggedFunctionType    : +0x20 type_parameters(4)
 *                             +0x24 result_type(4)
 *                             +0x28 parameter_types(4)
 *                             +0x2c named_parameter_names(4)
 *                             +0x30 packed_parameter_counts_(4)  <-- 位域
 *                             +0x34 packed_type_parameter_counts_(4)
 *
 * packed_parameter_counts_ 位域（d3_object.h:9901-9923）：
 *   bit 0      num_implicit_parameters   (1 bit)
 *   bit 1      has_named_optional_parameters (1 bit)
 *   bit 2..15  num_fixed_parameters       (14 bits)
 *   bit 16..29 num_optional_parameters    (14 bits)
 * packed_type_parameter_counts_：
 *   bit 0..7   num_parent_type_arguments
 *   bit 8..15  num_type_parameters
 *
 * 关键语义（d3_object.cc:9780 AreValidArgumentCounts）：
 *   num_pos_params = num_fixed_parameters + num_opt_pos_params
 *   隐式参数（receiver / 类型参数占位）已计入 num_fixed，
 *   但对用户可见的值参数个数 = num_fixed - num_implicit。
 *   这正是 E9 中 typeOf 报 nfix=1 而实际 0 值参数的根因。
 * ------------------------------------------------------------------------- */
typedef struct {
    int type_params;      /* num_type_parameters */
    int parent_type_args;
    int num_implicit;     /* 隐式参数（receiver 等） */
    int has_named;
    int num_fixed;        /* 含隐式 */
    int num_optional;
    int value_params;     /* = num_fixed - num_implicit，用户可见位置参数 */
    int nparam_types;     /* parameter_types 数组长度 */
    int pt_cid;           /* parameter_types 的 class id */
    int has_signature;    /* 1=解析到 FunctionType */
} FAEE_SIG;

static int faee_cid(uintptr_t base, uint32_t c);   /* 前向声明（定义在下方） */

static void faee_parse_signature(uintptr_t hb, uintptr_t ftu, FAEE_SIG* s) {
    memset(s, 0, sizeof(*s));
    s->num_implicit = -1; s->num_fixed = -1; s->num_optional = -1;
    s->value_params = -1; s->type_params = -1; s->parent_type_args = -1;
    uint32_t packed = *(uint32_t*)(ftu + 0x30);
    uint32_t tpacked = *(uint32_t*)(ftu + 0x34);
    s->num_implicit  = (int)(packed & 1);
    s->has_named     = (int)((packed >> 1) & 1);
    s->num_fixed     = (int)((packed >> 2) & 0x3FFF);
    s->num_optional  = (int)((packed >> 16) & 0x3FFF);
    s->parent_type_args = (int)(tpacked & 0xFF);
    s->type_params     = (int)((tpacked >> 8) & 0xFF);
    s->value_params    = s->num_fixed - s->num_implicit;
    /* parameter_types 数组长度 */
    uint32_t arr = *(uint32_t*)(ftu + 0x28);
    int ac = faee_cid(hb, arr);
    s->pt_cid = ac;
    if (ac == FAEE_CID_ARRAY || ac == FAEE_CID_IMMUTABLEARRAY || ac == FAEE_CID_GROWABLEARRAY) {
        uintptr_t au = (hb | (uintptr_t)arr) - 1;
        /* UntaggedArray: type_arguments@+0x08, length@+0x0c (COMPRESSED_SMI), data@+0x10 */
        s->nparam_types = (int)((int32_t)(*(uint32_t*)(au + 0x0c)) >> 1);
    } else {
        s->nparam_types = -1;
    }
    s->has_signature = 1;
}

/* 取 Function 的真实 FunctionType（解 WSR 包装），返回其未打标地址；失败返回 0 */
static uintptr_t faee_func_signature(uintptr_t hb, uintptr_t fu) {
    uint32_t sc = *(uint32_t*)(fu + 0x20);
    if (!(sc & 1)) return 0;
    int cid = faee_cid(hb, sc);
    uintptr_t su = (hb | (uintptr_t)sc) - 1;
    if (cid == FAEE_CID_FUNCTIONTYPE) return su;
    if (cid == FAEE_CID_WSR) {
        /* WSR: target@+0x08, replacement@+0x0c */
        uint32_t t = *(uint32_t*)(su + 0x08), r = *(uint32_t*)(su + 0x0c);
        if (faee_cid(hb, t) == FAEE_CID_FUNCTIONTYPE) return (hb | (uintptr_t)t) - 1;
        if (faee_cid(hb, r) == FAEE_CID_FUNCTIONTYPE) return (hb | (uintptr_t)r) - 1;
    }
    return 0;
}

/* 打印参数类型数组的每一项：cid + class-id + 类型参数标记 */
static void faee_dump_param_types(uintptr_t hb, uintptr_t nul, uintptr_t ftu,
                                  const FAEE_SIG* s, const char* tag) {
    uint32_t arr = *(uint32_t*)(ftu + 0x28);
    if (s->nparam_types <= 0) return;
    uintptr_t au = (hb | (uintptr_t)arr) - 1;
    int n = s->nparam_types;
    for (int k = 0; k < n && k < 10; k++) {
        uint32_t te = *(uint32_t*)(au + 0x10 + 4 * k);
        int tc = faee_cid(hb, te);
        const char* kind = "?";
        int clsid = -1;
        if (tc == FAEE_CID_TYPE) {                 /* Type: class-id 在 flags bits[3..] */
            uintptr_t tu = (hb | (uintptr_t)te) - 1;
            clsid = (int)((*(uint32_t*)(tu + 0x10) >> 3) & 0xFFFFF);
            kind = (clsid == FAEE_CID_NULL) ? "dynamic" : "Type";
        } else if (tc == FAEE_CID_TYPEPARAM) {
            kind = "TypeParameter";
        } else if (tc == FAEE_CID_NULL) {
            kind = "Null";
        } else if (tc == FAEE_CID_FUNCTIONTYPE) {
            kind = "FunctionType";
        }
        printf("[%s]   param[%d] cid=%d %s class_id=%d\n", tag, k, tc, kind, clsid);
    }
}

/* 把堆中 Library 的 ObjectPtr 构造成合法 Dart_Handle。
 * 源码依据（Dart 3.11.5，见 host/ref/）:
 *   dart_api_3.11.5.h : typedef struct _Dart_Handle* Dart_Handle;   // 指针，不是裸 ObjectPtr
 *   d3_handles.h      : class LocalHandle { ObjectPtr ptr_; };      // 单字段，offset 0
 *   d3_dart_api_impl.h: Api::UnwrapHandle(h)=(LocalHandle*)h->ptr();
 *   dart_api_impl     : Api::NewHandle(T,obj)=reinterpret_cast<Dart_Handle>(zone->MakeHandle(obj))
 * 因此"指向仅含 ObjectPtr 的槽的指针"与 VM 自己分配出来的 LocalHandle 逐位等价。
 * 真机机器码 a21d10 `ldr x8,[x19]`（x19=Dart_Handle）也实证 VM 正是这样解引用。
 * 限制: 栈槽不在 VM 的 API zone 里，GC 不会扫描；这里只用于 old-space、
 *       不可移动的 Library 对象，且调用前后都以 Dart_LibraryUrl 复核身份。 */
static Dart_Handle faee_handle_from_object(uintptr_t tagged_objptr, uintptr_t* slot) {
    *slot = tagged_objptr;
    return (Dart_Handle)slot;
}

/* 读取压缩指针指向对象的 class id；不可读返回 -1 */
static int faee_cid(uintptr_t base, uint32_t c) {
    if (!(c & 1)) return -1;
    uintptr_t u = (base | (uintptr_t)c) - 1;
    if (!is_readable(u)) return -1;
    return (int)((*(uint32_t*)u >> 12) & 0xFFFFF);
}

/* E13: 只读解码 ChangelogEntry 返回对象的四个业务字段。
 * 直接按压缩指针读内存（e6_read_string），不构造 new-space handle、不改对象。
 * 字段偏移: header 8B; category@+0x08(enum实例,int32 index); scopes@+0x0c(GrowableObjectArray)
 *           breaking@+0x10(Bool单例,value_@+0x08); text@+0x14(OneByteString)。 */
static void e13_decode_entry(uintptr_t hb, uintptr_t nul0, Dart_Handle res, const char* tag) {
    uintptr_t op = *(uintptr_t*)res;
    uintptr_t u  = op - 1;
    uint32_t cat = *(uint32_t*)(u+0x08);
    uint32_t scp = *(uint32_t*)(u+0x0c);
    uint32_t brk = *(uint32_t*)(u+0x10);
    uint32_t txt = *(uint32_t*)(u+0x14);
    char tbuf[512];
    int tlen = e6_read_string(hb, nul0, txt, tbuf, sizeof(tbuf));
    uintptr_t bu = (hb | (uintptr_t)brk) - 1;
    int bval = is_readable(bu+0x10) ? (int)(*(uint8_t*)(bu+0x08)) : -1;
    uintptr_t cu = (hb | (uintptr_t)cat) - 1;
    int cidx = is_readable(cu+0x10) ? (int)(*(int32_t*)(cu+0x08)) : -1;
    uintptr_t su = (hb | (uintptr_t)scp) - 1;
    int32_t slen = is_readable(su+0x10) ? ((int32_t)(*(uint32_t*)(su+0x0c))>>1) : -1;
    printf("[%s] category=%d scopes.len=%d breaking=%d text=\"%s\"\n",
           tag, cidx, slen, bval, tlen>=0?tbuf:"<decode-failed>");
    if (slen>0 && slen<16) {
        uint32_t dcp = *(uint32_t*)(su+0x10);
        uintptr_t dau = (hb | (uintptr_t)dcp) - 1;
        printf("[%s]   scopes:", tag);
        for (int k=0;k<slen && k<8;k++) {
            uint32_t ec = *(uint32_t*)(dau+0x10+k*4);
            char ebuf[256]; int el = e6_read_string(hb,nul0,ec,ebuf,sizeof(ebuf));
            printf(" [%d]=\"%s\"", k, el>=0?ebuf:"<non-str>");
        }
        printf("\n");
    }
}

int main(int argc, char** argv) {
    setvbuf(stdout,NULL,_IONBF,0);

    const char* dir = (argc > 1) ? argv[1] : "/data/local/tmp/faee";
    const char* stage = (argc > 2) ? argv[2] : "e3";
    char path[512];
    srand((unsigned)time(NULL));

    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;   /* 允许 handler 内嵌套 SEGV（longjmp 逃逸） */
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

    /* ---- LLDB 协作模式：FAEE_LLD=1 时，写 bias 文件并停在 SIGTRAP ----
     * 供 lldb_e4.py 读取 bias、加载符号模块、按绝对地址下断点。 */
    if (getenv("FAEE_LLD")) {
        FILE* lf=fopen("/data/local/tmp/faee/lld_bias.txt","w");
        if(lf){fprintf(lf,"0x%lx\n",(unsigned long)g_bias_flutter);fclose(lf);}
        printf("[FAEE][LLD] READY bias=0x%lx (waiting SIGTRAP)\n",(unsigned long)g_bias_flutter);
        fflush(stdout);
        raise(SIGTRAP);
    }

    g_vm_data  = g_bias_app + APP_SYMS[A_VM_DATA].value;
    g_vm_instr = g_bias_app + APP_SYMS[A_VM_INSTR].value;
    g_iso_data = g_bias_app + APP_SYMS[A_ISO_DATA].value;
    g_iso_instr= g_bias_app + APP_SYMS[A_ISO_INSTR].value;
    g_vm_instr_sz  = FAEE_VM_INSTR_SZ;   /* E1: VM Instr header w0 */
    g_iso_instr_sz = FAEE_ISO_INSTR_SZ;  /* E1: ISO Instr header w0 */

    for (int i=0;i<VM_SYMS_N;i++) g_fn[i]=(void*)(g_bias_flutter+VM_SYMS[i].value);

    if (memcmp(g_fn[S_INIT],DART_INIT_FIRST32,32)!=0){fail("Dart_Initialize 指纹不符");return 1;}
    step("Dart_Initialize 指纹校验通过");

    /* ---- Flags 补丁 ---- */
    uint8_t* fi=(uint8_t*)(g_bias_flutter+FLAGS_INITIALIZED_ADDR);
    printf("[FAEE] Flags::initialized_ %d -> 1\n",*fi);
    *fi=1;
    uint8_t* fp=(uint8_t*)(g_bias_flutter+FLAG_PRECOMPILED_MODE_ADDR);
    printf("[FAEE] FLAG_precompiled_mode %d -> 1\n",*fp);
    *fp=1;
    /* E12: 可选 RegExp 解释模式（仅 FAEE_IRREGEXP=1 时生效）。
     * 这是修正 VM 运行时引擎配置，不伪造任何对象/签名/元数据。 */
    if (getenv("FAEE_IRREGEXP")) {
        uint8_t* fr=(uint8_t*)(g_bias_flutter+FLAG_INTERPRET_IRREGEXP_ADDR);
        printf("[FAEE] FLAG_interpret_irregexp %d -> 1 (E12 env)\n",*fr);
        *fr=1;
    }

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

    /* ---- BSS 补丁（3 个 DLRT 槽，engine 在读快照时写，FAEE 需手动补） ---- */
    patch_bss();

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

    /* ---- E20RAW: 直接调用给定 vaddr 的叶子函数（真机对照用，纯只读不改 VM 状态）----
     * 用法: faee_host <dir> e20raw <vaddr_hex> <nargs:1|2> <arg1> [arg2]
     * Dart AOT arm64 calling convention: x0=隐式(context), x1=arg0, x2=arg1, 返回 x0。
     * 仅用于 E18 已证实的纯叶子函数（不访存/不调用/无栈帧），不做通用调用。 */
    if (strcmp(stage, "e20raw") == 0) {
        if (argc < 5) {
            printf("[E20RAW] usage: faee_host <dir> e20raw <vaddr_hex> <nargs:0..6> [arg1..arg6]\n");
            return 2;
        }
        uintptr_t va = strtoull(argv[3], NULL, 16);
        int nargs = atoi(argv[4]);
        if (nargs < 0 || nargs > 6) {
            printf("[E20RAW-FAIL] only nargs=0..6 supported, got %d\n", nargs); return 2;
        }
        int64_t a1 = nargs >= 1 ? (int64_t)strtoll(argv[5], NULL, 0) : 0;
        int64_t a2 = nargs >= 2 ? (int64_t)strtoll(argv[6], NULL, 0) : 0;
        int64_t a3 = nargs >= 3 ? (int64_t)strtoll(argv[7], NULL, 0) : 0;
        int64_t a4 = nargs >= 4 ? (int64_t)strtoll(argv[8], NULL, 0) : 0;
        int64_t a5 = nargs >= 5 ? (int64_t)strtoll(argv[9], NULL, 0) : 0;
        int64_t a6 = nargs >= 6 ? (int64_t)strtoll(argv[10], NULL, 0) : 0;
        uintptr_t target = g_bias_app + va;
        typedef uint64_t (*raw0_fn)(uint64_t);
        typedef uint64_t (*raw1_fn)(uint64_t, uint64_t);
        typedef uint64_t (*raw2_fn)(uint64_t, uint64_t, uint64_t);
        typedef uint64_t (*raw3_fn)(uint64_t, uint64_t, uint64_t, uint64_t);
        typedef uint64_t (*raw4_fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        typedef uint64_t (*raw5_fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        typedef uint64_t (*raw6_fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        printf("[E20RAW] vaddr=0x%lx abs=0x%lx nargs=%d a1=%lld a2=%lld a3=%lld\n",
               (unsigned long)va, (unsigned long)target, nargs,
               (long long)a1, (long long)a2, (long long)a3); fflush(stdout);
        uint64_t r;
        /* Dart AOT hash 家族参数槽跳过 x4(x4 另有用途),真实槽位 x1,x2,x3,x5,x6,x7。
         * 用内联汇编把参数放到正确寄存器,绕过 C 调用约定的 x1,x2,x3,x4 连续布局。 */
        uint64_t q1=(uint64_t)a1,q2=(uint64_t)a2,q3=(uint64_t)a3,
                 q4=(uint64_t)a4,q5=(uint64_t)a5,q6=(uint64_t)a6;
        switch (nargs) {
            case 0: r = ((raw0_fn)target)(0); break;
            case 1: r = ((raw1_fn)target)(0, q1); break;
            case 2: r = ((raw2_fn)target)(0, q1, q2); break;
            case 3: r = ((raw3_fn)target)(0, q1, q2, q3); break;
            case 4: /* x1,x2,x3,x5 */
                asm volatile("mov x4, %[v4]\n\tmov x5, %[v4]\n\tmov x6, %[dummy]\n\tmov x7, %[dummy]"
                    : : [v4]"r"(q4), [dummy]"r"(0UL) : "x4","x5","x6","x7");
                r = ((raw4_fn)target)(0, q1, q2, q3, q4); break;
            case 5: /* x1,x2,x3,x5,x6 */
                asm volatile("mov x5, %[v4]\n\tmov x6, %[v5]"
                    : : [v4]"r"(q4), [v5]"r"(q5) : "x5","x6");
                r = ((raw5_fn)target)(0, q1, q2, q3, q4, q5); break;
            case 6: /* x1,x2,x3,x5,x6,x7 */
                asm volatile("mov x5, %[v4]\n\tmov x6, %[v5]\n\tmov x7, %[v6]"
                    : : [v4]"r"(q4), [v5]"r"(q5), [v6]"r"(q6) : "x5","x6","x7");
                r = ((raw6_fn)target)(0, q1, q2, q3, q4, q5, q6); break;
            default: r = 0; break;
        }
        printf("[E20RAW] result u=0x%llx s=%lld\n",
               (unsigned long long)r, (long long)r); fflush(stdout);
        return 0;
    }

    /* ---- E20HASH: hash 家族专用 trampoline,按真实槽位 x1,x2,x3,x5,x6,x7 传参 ----
     * 用法: faee_host <dir> e20hash <vaddr> <nargs:2..6> <arg1>...
     * 纯汇编设置全部参数寄存器后 blr,绕过 C ABI 的 x4 占用。 */
    if (strcmp(stage, "e20hash") == 0) {
        if (argc < 6) { printf("[E20HASH] usage: ... e20hash <vaddr> <nargs:2..6> <args...>\n"); return 2; }
        uintptr_t va = strtoull(argv[3], NULL, 16);
        int n = atoi(argv[4]);
        if (n < 2 || n > 6) { printf("[E20HASH-FAIL] nargs 2..6 only\n"); return 2; }
        uint64_t q[6] = {0};
        for (int i=0;i<n;i++) q[i]=(uint64_t)strtoll(argv[5+i],NULL,0);
        uintptr_t target = g_bias_app + va;
        uint64_t r=0;
        printf("[E20HASH] vaddr=0x%lx n=%d q1=0x%llx q2=0x%llx q3=0x%llx q4=0x%llx q5=0x%llx q6=0x%llx\n",
               (unsigned long)va,n,(unsigned long long)q[0],(unsigned long long)q[1],
               (unsigned long long)q[2],(unsigned long long)q[3],(unsigned long long)q[4],
               (unsigned long long)q[5]); fflush(stdout);
        /* x0=0(context), x1=q1, x2=q2, x3=q3, x5=q4, x6=q5, x7=q6; x4 不动(编译器不用于参数) */
        asm volatile(
            "mov x0, #0\n\t"
            "mov x1, %[a1]\n\t"
            "mov x2, %[a2]\n\t"
            "mov x3, %[a3]\n\t"
            "mov x5, %[a4]\n\t"
            "mov x6, %[a5]\n\t"
            "mov x7, %[a6]\n\t"
            "blr %[fn]\n\t"
            "mov %[out], x0\n\t"
            : [out] "=r"(r)
            : [a1]"r"(q[0]),[a2]"r"(q[1]),[a3]"r"(q[2]),[a4]"r"(q[3]),[a5]"r"(q[4]),[a6]"r"(q[5]),[fn]"r"(target)
            : "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14",
              "x16","x17","x30","memory"
        );
        printf("[E20HASH] result u=0x%llx s=%lld\n",(unsigned long long)r,(long long)r); fflush(stdout);
        return 0;
    }

    /* ---- E21DUMP: 真机 dump 一个真实 Dart String 对象，供离线独立 decode ----
     * 用法: faee_probe <dir> e21dump [text]
     * 只调用官方 Dart_NewStringFromCString / Dart_StringToCString 创建并验证对象，
     * 然后只读 dump 对象头 + slots；不构造 fake handle、不改 VM 元数据。 */
    if (strcmp(stage, "e21dump") == 0) {
        const char* text = (argc > 3) ? argv[3] : "FAEE-E21-object";
        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + FAEE_NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        Dart_Handle h = FN(S_NEWSTR, Dart_NewStr_fn)(text);
        if (FN(S_IS_ERROR, Dart_IsError_fn)(h)) {
            printf("[E21DUMP-FAIL] %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(h));
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        const char* cs = NULL;
        FN(S_STR_TO_CSTR, Dart_StrToC_fn)(h, &cs);
        uintptr_t op = *(uintptr_t*)h;
        uintptr_t u = op - 1;
        printf("[E21DUMP] hb=0x%lx null=0x%lx tagged=0x%llx untagged=0x%llx cid=%d\n",
               (unsigned long)hb, (unsigned long)nul0,
               (unsigned long long)op, (unsigned long long)u,
               (int)((*(uint32_t*)u >> 12) & 0xFFFFF));
        printf("[E21DUMP] truth=\"%s\" len=%d\n", cs ? cs : "?", cs ? (int)strlen(cs) : -1);
        for (int i = 0; i < 16; i++)
            printf("[E21DUMP] slot[%d]=0x%08x\n", i, *(uint32_t*)(u + i*4));
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ---- E25SNAP: 真机快照 —— 从真实 Dart AOT 执行现场捕获 PP(x27)/dispatch(x21)/THR(x26) ----
     * 用法: faee_probe <dir> e25snap [nameSubstr]
     *
     * 背景: E20/E22 的 PP 与 E20b 的 dispatch 表都是沙箱构造的最小模型。
     * 要让真实 caller 读真实常量,必须从"活的 isolate"里拿到:
     *   - x27 = PP (ObjectPool data base)
     *   - x21 = dispatch table base
     *   - x26 = THR (Thread)
     * 这三者是 Dart AOT arm64 的保留寄存器,只在 Dart 代码真正执行时才有值。
     * 做法(零伪造、非 ptrace):
     *   1) 用 e9closure 逻辑扫堆找到目标 Closure(默认 ddg,有真机 truth),
     *      读 Function.entry_point_ 得到真实 AOT 入口。
     *   2) 在入口处写一条 `brk #0`(0xd4200000),把覆盖的 4 字节保存;
     *      __clear_cache + mprotect(PROT_READ|PROT_WRITE|PROT_EXEC) 使代码段可写。
     *   3) 通过 Dart_InvokeClosure 真机调用 → 命中 brk → SIGTRAP handler 从
     *      ucontext 读 x21/x26/x27 原样打印,再恢复原指令、把 PC 回退 4 字节。
     *   4) 打印 PP/dispatch/THR 指针附近内存的十六进制,供离线反序列化重建。
     * 输出标记:
     *   [E25SNAP] REG x21=0x... x26=0x... x27=0x...
     *   [E25SNAP] MEM <label> 0x<addr>+0x<off>: <16 hex bytes>
     */
    if (strcmp(stage, "e25snap") == 0 || strcmp(stage, "e26graph") == 0) {
        int do_graph = (strcmp(stage, "e26graph") == 0);
        const char* want = (argc > 3) ? argv[3] : "ddg";
        /* E33: 可选 argv[4]=a:<vaddr> / f:<vaddr> / 裸 vaddr,
         * 指定真机下断点的 AOT 指令地址;默认仍下在目标函数入口。 */
        const char* trap_spec = (argc > 4) ? argv[4] : "";
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        g_nregs = 0; parse_maps();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        printf("\n[E25SNAP] ===== 真机 PP/dispatch/THR 寄存器快照 (零伪造) =====\n");
        printf("[E25SNAP] want=\"%s\" heap_base=0x%lx bias_app=0x%lx\n",
               want, (unsigned long)hb, (unsigned long)g_bias_app);

        /* step 1: 扫堆找 Closure → Function → entry_point_ */
        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();
        uintptr_t target_closure = 0, func_entry = 0;
        uintptr_t main_function_ptr = 0, main_code_entry = 0;
        uint32_t main_function_c = 0, main_library_c = 0;
        char found_nm[128] = {0};
        for (int r = 0; r < g_nregs && !target_closure; r++) {
            uintptr_t st = g_regs[r].start, en = g_regs[r].end;
            if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
            if (en - st > 512u * 1024 * 1024) continue;
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; continue; }
            for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en && !target_closure; p += 4) {
                uint32_t v = *(uint32_t*)p;
                if (!(v & 1)) continue;
                uintptr_t ob = (hb | (uintptr_t)v) - 1;
                if (!is_readable(ob) || !is_readable(ob + 0x30)) continue;
                if (((*(uint32_t*)ob >> 12) & 0xFFFFFu) != 57) continue;   /* Closure */
                uint32_t fc = *(uint32_t*)(ob + 0x14);
                if (!(fc & 1)) continue;
                uintptr_t fu = (hb | (uintptr_t)fc) - 1;
                if (!is_readable(fu) || !is_readable(fu + 0x40)) continue;
                if (((*(uint32_t*)fu >> 12) & 0xFFFFFu) != 7) continue;     /* Function */
                char nm[128]; nm[0] = 0;
                e6_read_string(hb, nul0, *(uint32_t*)(fu + 0x18), nm, sizeof(nm));
                if (strstr(nm, want) == NULL) continue;
                target_closure = hb | (uintptr_t)v;
                func_entry = *(uintptr_t*)(fu + 8);   /* entry_point_ 裸 PC */
                /* E33: Dart_InvokeClosure 走 unchecked_entry_point_(+0x10)。
                 * ddg 的 checked/unchecked 入口恰好重合,main 不重合;
                 * 反射入口必须下在 +0x10,否则 brk 永远打不到。 */
                if (strstr(nm, "main") != NULL) {
                    uintptr_t unchecked = *(uintptr_t*)(fu + 0x10);
                    uint32_t code_c = *(uint32_t*)(fu + 0x2c);
                    main_function_ptr = fu;
                    main_function_c = fc;
                    printf("[E25SNAP] main fn.entry=0x%lx fn.unchecked=0x%lx code_c=0x%x\n",
                           (unsigned long)*(uintptr_t*)(fu + 8),
                           (unsigned long)unchecked, code_c);
                    if (code_c & 1) {
                        uintptr_t cou = (hb | (uintptr_t)code_c) - 1;
                        if (is_readable(cou + 0x20)) {
                            main_code_entry = *(uintptr_t*)(cou + 0x08);
                            printf("[E25SNAP] main Code.entry=0x%lx Code.unchecked=0x%lx\n",
                                   (unsigned long)main_code_entry,
                                   (unsigned long)*(uintptr_t*)(cou + 0x18));
                        }
                    }
                    /* brk 仍下在 direct wrapper(0x6ba69c),这是离线回放入口；
                     * 下面先用 E6 预处理让 Dart_Invoke 能走到这里。 */
                    uint32_t oc = *(uint32_t*)(fu + 0x1c);
                    if ((oc & 1) && is_readable((hb | (uintptr_t)oc) - 1)) {
                        uintptr_t ou = (hb | (uintptr_t)oc) - 1;
                        uint32_t lc = *(uint32_t*)(ou + 0x24);
                        if ((lc & 1) && is_readable((hb | (uintptr_t)lc) - 1)) {
                            main_library_c = lc;
                            printf("[E25SNAP] main Library ObjectPtr=0x%lx\n",
                                   (unsigned long)(hb | (uintptr_t)lc));
                        }
                    }
                }
                snprintf(found_nm, sizeof(found_nm), "%s", nm);
                break;
            }
            g_scan_active = 0;
        }
        /* E33: Closure 指向的 Function 是 wrapper(0x6ba69c),但 Rbi 库字典里的
         * main Function 入口是 body(0x7bf780)。Dart_Invoke 走字典,所以必须
         * 改用字典 Function 做预处理/断点,否则签名和入口都对不上。 */
        if (main_library_c) {
            uintptr_t lu = (hb | (uintptr_t)main_library_c) - 1;
            uint32_t dc = *(uint32_t*)(lu + 0x14);
            if ((dc & 1) && is_readable((hb | (uintptr_t)dc) - 1)) {
                uintptr_t du = (hb | (uintptr_t)dc) - 1;
                int32_t dict_size = (int32_t)(*(uint32_t*)(du + 0xc)) >> 1;
                for (int32_t i = 0; i < dict_size; i++) {
                    uint32_t e = *(uint32_t*)(du + 0x10 + 4 * i);
                    if (!(e & 1)) continue;
                    uintptr_t ob = (hb | (uintptr_t)e) - 1;
                    if (!is_readable(ob + 0x40)) continue;
                    if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 7) continue;
                    char nm[128]; nm[0] = 0;
                    if (e6_read_string(hb, nul0, *(uint32_t*)(ob + 0x18),
                                       nm, sizeof(nm)) < 0) continue;
                    if (strcmp(nm, "main") != 0) continue;
                    uint32_t cc = *(uint32_t*)(ob + 0x2c);
                    main_function_c = e;
                    main_function_ptr = ob;
                    func_entry = *(uintptr_t*)(ob + 8);
                    if ((cc & 1) && is_readable((hb | (uintptr_t)cc) - 1)) {
                        uintptr_t cou = (hb | (uintptr_t)cc) - 1;
                        main_code_entry = *(uintptr_t*)(cou + 8);
                    }
                    printf("[E25SNAP] E33 dict main fn=0x%x entry=0x%lx (vaddr=0x%lx)\n",
                           e, (unsigned long)func_entry,
                           (unsigned long)(func_entry - g_bias_app));
                    break;
                }
            }
        }
        if (!target_closure || !func_entry || !is_readable(func_entry)) {
            printf("[E25SNAP-FAIL] 找不到 Closure/entry want=%s\n", want);
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        printf("[E25SNAP] closure=0x%lx name=%s entry=0x%lx (vaddr=0x%lx)\n",
               (unsigned long)target_closure, found_nm, (unsigned long)func_entry,
               (unsigned long)(func_entry - g_bias_app));

        /* E33: 复刻 E6 的最小预处理,让顶层 Dart_Invoke 真能进入 main。
         * 不改静态文件,只改本进程运行时 Function/Library 元数据。 */
        int want_list_arg = (strstr(found_nm, "main") != NULL);
        if (want_list_arg && main_function_ptr && main_library_c) {
            uint32_t* ktagp = (uint32_t*)(main_function_ptr + 0x30);
            *ktagp |= (1u << 26);  /* has_pragma */
            if (main_code_entry)
                *(uintptr_t*)(main_function_ptr + 8) = main_code_entry;
            uintptr_t lu = (hb | (uintptr_t)main_library_c) - 1;
            uint32_t dc = *(uint32_t*)(lu + 0x14);
            if ((dc & 1) && is_readable((hb | (uintptr_t)dc) - 1)) {
                uintptr_t du = (hb | (uintptr_t)dc) - 1;
                int32_t dict_size = (int32_t)(*(uint32_t*)(du + 0xc)) >> 1;
                int filled = 0;
                for (int32_t i = 0; i < dict_size; i++) {
                    uint32_t e = *(uint32_t*)(du + 0x10 + 4 * i);
                    int is_null = !(e & 1) || (hb | (uintptr_t)e) == nul0;
                    if (is_null || e == main_function_c) {
                        *(uint32_t*)(du + 0x10 + 4 * i) = main_function_c;
                        filled++;
                    }
                }
                printf("[E25SNAP] E33 prep: dict=%d filled=%d\n", dict_size, filled);
            }
            Dart_Handle core_name = FN(S_NEWSTR, Dart_NewStr_fn)("dart:core");
            Dart_Handle core = FN(S_LOOKUP_LIB, Dart_LookupLibrary_fn)(core_name);
            if (!FN(S_IS_ERROR, Dart_IsError_fn)(core)) {
                uintptr_t corep = *(uintptr_t*)core;
                uint32_t cdc = *(uint32_t*)(corep - 1 + 0x14);
                if ((cdc & 1) && is_readable((hb | (uintptr_t)cdc) - 1)) {
                    uintptr_t cdu = (hb | (uintptr_t)cdc) - 1;
                    int32_t cdlen = (int32_t)(*(uint32_t*)(cdu + 0xc)) >> 1;
                    uint32_t donor_fn = 0;
                    for (int32_t i = 0; i < cdlen - 1; i++) {
                        uint32_t e = *(uint32_t*)(cdu + 0x10 + 4 * i);
                        if (!(e & 1)) continue;
                        uintptr_t ob = (hb | (uintptr_t)e) - 1;
                        if (!is_readable(ob + 0x40)) continue;
                        if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 7) continue;
                        char dnm[64]; dnm[0] = 0;
                        if (e6_read_string(hb, nul0, *(uint32_t*)(ob + 0x18),
                                           dnm, sizeof(dnm)) >= 0 &&
                            strcmp(dnm, "identityHashCode") == 0) {
                            donor_fn = e; break;
                        }
                    }
                    if (donor_fn) {
                        uint32_t dsig = *(uint32_t*)((hb | (uintptr_t)donor_fn) - 1 + 0x20);
                        uintptr_t dsig_u = (hb | (uintptr_t)dsig) - 1;
                        if (is_readable(dsig_u) &&
                            (((*(uint32_t*)dsig_u >> 12) & 0xFFFFF) == FAEE_CID_WSR)) {
                            uint32_t inner = *(uint32_t*)(dsig_u + 0xc);
                            if ((inner & 1) && is_readable((hb | (uintptr_t)inner) - 1)) {
                                dsig = inner;
                                dsig_u = (hb | (uintptr_t)inner) - 1;
                            }
                        }
                        if (is_readable(dsig_u) &&
                            (((*(uint32_t*)dsig_u >> 12) & 0xFFFFF) == FAEE_CID_FUNCTIONTYPE)) {
                            *(uint32_t*)(main_function_ptr + 0x20) = dsig;
                            printf("[E25SNAP] E33 prep: signature dsig=0x%x\n", dsig);
                        }
                    }
                }
            }
        }

        /* E33: Dart_Invoke 的 checked 路径不经过 direct wrapper,
         * 默认直接在 body 下断点;argv[4] 可改到指定 AOT 指令处取证。 */
        if (want_list_arg) {
            func_entry = g_bias_app + FAEE_MAIN_BODY;
        }
        if (trap_spec && trap_spec[0]) {
            uintptr_t off = 0;
            if (trap_spec[0] == 'f' && trap_spec[1] == ':')
                off = strtoull(trap_spec + 2, NULL, 16), func_entry = g_bias_flutter + off;
            else if (trap_spec[0] == 'a' && trap_spec[1] == ':')
                off = strtoull(trap_spec + 2, NULL, 16), func_entry = g_bias_app + off;
            else
                off = strtoull(trap_spec, NULL, 16), func_entry = g_bias_app + off;
            printf("[E25SNAP] E33 trap override 0x%lx (off=0x%lx)\n",
                   (unsigned long)func_entry, (unsigned long)off);
        }

        /* step 2: 在入口写 brk #0,保存原 4 字节 */
        g_heap_base = hb;  /* E34: handler 内按此判定寄存器是否指向 heap */
        uint32_t orig_insn = *(volatile uint32_t*)func_entry;
        uintptr_t page = func_entry & ~((uintptr_t)4095);
        if (mprotect((void*)page, 4096, PROT_READ|PROT_WRITE|PROT_EXEC) != 0) {
            printf("[E25SNAP-FAIL] mprotect RWX 失败\n");
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        *(volatile uint32_t*)func_entry = 0xd4200000u;  /* brk #0 */
        __builtin___clear_cache((char*)func_entry, (char*)func_entry + 4);

        /* step 3: 设置 SIGTRAP handler — 捕获真实寄存器 */
        static sigjmp_buf snap_jmp;
        g_snap_regs[0]=g_snap_regs[1]=g_snap_regs[2]=g_snap_regs[3]=0;
        for (int i = 0; i < 31; i++) g_snap_all[i] = 0;
        g_tpidr_el0 = 0;
        g_snap_stack_base = 0;
        g_dart_stack_base = 0;
        g_snap_pc = 0;
        struct sigaction sa; memset(&sa,0,sizeof(sa));
        sa.sa_sigaction = snap_trap_handler;
        sa.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigaction(SIGTRAP, &sa, NULL);

        uintptr_t slot = target_closure;
        Dart_Handle ch = faee_handle_from_object(target_closure, &slot);
        /* E33: main(List<String>) 走顶层 Dart_Invoke + 空 List；Closure 路径在
         * 当前 host runtime 会抛未处理异常,根本进不了 AOT 入口。其余函数沿用
         * i:65 + Dart_InvokeClosure,保持 ddg 既有 truth 不变。 */
        /* argv[5] 可指定实参形态 s:/b:/i:，默认 i:65 保持 ddg 历史行为。
         * U9 用 s:<changelog line> 抓 LocalSend _parseEntry 的真机现场。 */
        const char* arg_spec = (argc > 5) ? argv[5] : "i:65";
        int zero_args = (strncmp(arg_spec, "z:", 2) == 0);
        Dart_Handle one = 0;
        if (want_list_arg) one = FN(S_NEW_LIST, Dart_NewList_fn)(0);
        else if (zero_args) { /* 零值参数闭包：不构造实参 */ }
        else if (strncmp(arg_spec, "s:", 2) == 0)
            one = FN(S_NEWSTR, Dart_NewStr_fn)(arg_spec + 2);
        else if (strncmp(arg_spec, "b:", 2) == 0)
            one = FN(S_NEWBOOL, Dart_NewBool_fn)(atoi(arg_spec + 2) ? 1 : 0);
        else if (strncmp(arg_spec, "i:", 2) == 0)
            one = FN(S_NEWINT, Dart_NewInt_fn)(strtoll(arg_spec + 2, NULL, 10));
        else one = FN(S_NEWINT, Dart_NewInt_fn)(65);
        Dart_Handle av[1] = { one };
        printf("[E25SNAP] %s(%s, %s) ... 等待 SIGTRAP\n",
               want_list_arg ? "Dart_Invoke(main)" : "Dart_InvokeClosure",
               want_list_arg ? "package:localsend_app/main.dart" : found_nm,
               want_list_arg ? "List(0)" : (zero_args ? "()" : arg_spec)); fflush(stdout);

        if (sigsetjmp(snap_jmp, 1) == 0) {
            g_snap_jmp = &snap_jmp;
            Dart_Handle inv_res;
            if (want_list_arg) {
                Dart_Handle fn_name = FN(S_NEWSTR, Dart_NewStr_fn)("main");
                Dart_Handle lib;
                if (main_library_c) {
                    static uintptr_t heap_lib_ptr;
                    heap_lib_ptr = hb | (uintptr_t)main_library_c;
                    lib = (Dart_Handle)&heap_lib_ptr;
                    printf("[E25SNAP] using heap Library handle 0x%lx\n",
                           (unsigned long)heap_lib_ptr);
                } else {
                    Dart_Handle lib_url = FN(S_NEWSTR, Dart_NewStr_fn)(
                        "package:localsend_app/main.dart");
                    lib = FN(S_LOOKUP_LIB, Dart_LookupLibrary_fn)(lib_url);
                    if (FN(S_IS_ERROR, Dart_IsError_fn)(lib)) {
                        printf("[E25SNAP] LookupLibrary ERROR: %s\n",
                               FN(S_GET_ERROR, Dart_GetError_fn)(lib));
                    }
                }
                inv_res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_name, 1, av);
            } else {
                inv_res = FN(S_INVOKE_CLOSURE, Dart_InvokeClosure_fn)(
                    ch, zero_args ? 0 : 1, zero_args ? NULL : av);
            }
            if (FN(S_IS_ERROR, Dart_IsError_fn)(inv_res)) {
                printf("[E25SNAP] invoke ERROR: %s\n",
                       FN(S_GET_ERROR, Dart_GetError_fn)(inv_res));
                Dart_Handle estr = FN(S_TOSTR, Dart_ToString_fn)(inv_res);
                if (!FN(S_IS_ERROR, Dart_IsError_fn)(estr)) {
                    const char*ecs = NULL;
                    FN(S_STR_TO_CSTR, Dart_StrToC_fn)(estr, &ecs);
                    printf("[E25SNAP] invoke ERROR ToString=%s\n", ecs ? ecs : "?");
                }
            }
            printf("[E25SNAP] invoke 返回且未触发 SIGTRAP\n");
        } else {
            /* 从 handler 的 siglongjmp 返回 */
        }
        g_snap_jmp = NULL;
        signal(SIGTRAP, SIG_DFL);

        /* 恢复原指令 */
        *(volatile uint32_t*)func_entry = orig_insn;
        __builtin___clear_cache((char*)func_entry, (char*)func_entry + 4);
        mprotect((void*)page, 4096, PROT_READ|PROT_EXEC);

        if (!g_snap_regs[2] && !g_snap_regs[0] && !g_snap_regs[1]) {
            printf("[E25SNAP-FAIL] 未捕获到 SIGTRAP,寄存器快照无效\n");
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        printf("[E25SNAP] REG x21(DISPATCH)=0x%lx x26(THR)=0x%lx x27(PP)=0x%lx x15(SP)=0x%lx\n",
               (unsigned long)g_snap_regs[0], (unsigned long)g_snap_regs[1],
               (unsigned long)g_snap_regs[2], (unsigned long)g_snap_regs[3]);

        /* E34: 落盘卡点现场栈窗口(含 PC 与 full regs 一并进 meta) */
        if (g_snap_stack_base) {
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/e25_stack.bin",dir);
            FILE* fp=fopen(fpath,"wb");
            if(fp){ fwrite(g_snap_stack,1,SNAP_STACK_LEN,fp); fclose(fp);
                    printf("[E25SNAP] WROTE %s base=0x%lx len=0x%x\n",
                           fpath,(unsigned long)g_snap_stack_base,SNAP_STACK_LEN); }
        }
        if (g_dart_stack_base) {
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/e25_dart_stack.bin",dir);
            FILE* fp=fopen(fpath,"wb");
            if(fp){ fwrite(g_dart_stack,1,SNAP_STACK_LEN,fp); fclose(fp);
                    printf("[E25SNAP] WROTE %s base=0x%lx len=0x%x\n",
                           fpath,(unsigned long)g_dart_stack_base,SNAP_STACK_LEN); }
        }
        /* E34: 卡点寄存器指向的堆对象窗口 */
        for (size_t k = 0; k < g_snap_heapobj_count; k++) {
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/e25_hobj%02d.bin",dir,(int)k);
            FILE* fp=fopen(fpath,"wb");
            if(fp){ fwrite(g_snap_heapobjs[k],1,SNAP_HEAPOBJ_LEN,fp); fclose(fp); }
        }
        printf("[E25SNAP] E34 heapobj_count=%zu\n", g_snap_heapobj_count);

        /* E35: 整段已用 heap dump —— 按页可读检查,不可读填 0。
           目的:验证回放里 "未捕获对象读到 0" 是否仅由内存覆盖不足造成。 */
        static unsigned char zpage[4096];
        if (g_heap_base) {
            enum { HEAP_FULL_LEN = 0x2000000 }; /* 32MB:LocalSend 堆对象可到 +0x162xxxx */
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/e25_heap_full.bin",dir);
            FILE* fp=fopen(fpath,"wb");
            if (fp) {
                for (size_t off = 0; off < HEAP_FULL_LEN; off += 4096) {
                    uintptr_t a = g_heap_base + off;
                    const unsigned char* src = (is_readable(a) && is_readable(a+4095))
                                               ? (const unsigned char*)a : zpage;
                    fwrite(src,1,4096,fp);
                }
                fclose(fp);
                printf("[E25SNAP] E35 WROTE %s base=0x%lx len=0x%x\n",
                       fpath,(unsigned long)g_heap_base,HEAP_FULL_LEN);
            }
        }
        /* E36: isolate 邻近区 16MB —— 覆盖 libflutter GOT 重定位目标(距 TLS 数 MB)。
           TLS 高位对齐到 16MB 作为起点,按页可读检查。 */
        if (g_tpidr_el0) {
            enum { ISO_FULL_LEN = 0x4000000 }; /* 64MB:覆盖 tls+~19MB 的 Dart JIT 引用对象 */
            uintptr_t ibase = (g_tpidr_el0 & 0xFFFFFFFFFF000000ULL); /* 16MB 对齐起点 */
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/e25_iso_full.bin",dir);
            FILE* fp=fopen(fpath,"wb");
            if (fp) {
                for (size_t off = 0; off < ISO_FULL_LEN; off += 4096) {
                    uintptr_t a = ibase + off;
                    const unsigned char* src = (is_readable(a) && is_readable(a+4095))
                                               ? (const unsigned char*)a : zpage;
                    fwrite(src,1,4096,fp);
                }
                fclose(fp);
                printf("[E25SNAP] E36 WROTE %s base=0x%lx len=0x%x\n",
                       fpath,(unsigned long)ibase,ISO_FULL_LEN);
            }
            /* U9: JIT/原生分配区可能落在 TLS 对齐起点之前。向下多抓 16MB，
               供离线回放覆盖 blr 目标；不假设一定够用。 */
            enum { ISO_PRE_LEN = 0x1000000 };
            uintptr_t pbase = ibase - ISO_PRE_LEN;
            snprintf(fpath,sizeof(fpath),"%s/e25_iso_pre.bin",dir);
            fp=fopen(fpath,"wb");
            if (fp) {
                for (size_t off = 0; off < ISO_PRE_LEN; off += 4096) {
                    uintptr_t a = pbase + off;
                    const unsigned char* src = (is_readable(a) && is_readable(a+4095))
                                               ? (const unsigned char*)a : zpage;
                    fwrite(src,1,4096,fp);
                }
                fclose(fp);
                printf("[E25SNAP] U9 WROTE %s base=0x%lx len=0x%x\n",
                       fpath,(unsigned long)pbase,ISO_PRE_LEN);
            }
        }

        /* step 4: dump 三块内存 —— 原始值 + 去 tag 后可读地址,写二进制快照文件 */
        /* x21/x26 是 Android heap tagged pointer(0xb4..),去高字节才可 /proc/self/maps 命中 */
        uintptr_t raw[3] = { g_snap_regs[2], g_snap_regs[0], g_snap_regs[1] };
        uintptr_t bases[3];
        for (int k=0;k<3;k++) {
            bases[k] = raw[k] & 0x00FFFFFFFFFFFFFFULL;
            if (raw[k] && !is_readable(bases[k]) && is_readable(raw[k])) bases[k] = raw[k];
        }
        const char* labels[3] = { "PP", "DISPATCH", "THR" };
        const char* files[3]  = { "e25_pp.bin", "e25_dispatch.bin", "e25_thr.bin" };
        /* E27b 静态闭包:main body 3 层调用链 THR 偏移最大 0x718,
         * 原 0x200 不够(0x6c32a8 访问 [x26,#0x610] 读到 0 导致 blr 跳飞)。
         * 扩到 0x800 覆盖 0x720;PP 最大 0x7c38,0x20000 足够;dispatch 全索引。 */
        /* U9: LocalSend 的 dispatch 索引可达 0x1087a*8=0x843d0,
         * 原 0x20000 不够；扩到 1MB 覆盖全部 cid 索引。 */
        size_t lens[3] = { 0x20000, 0x100000, 0x800 };
        printf("[E25SNAP] RAW x27(PP)=0x%lx x21(DISP)=0x%lx x26(THR)=0x%lx\n",
               (unsigned long)raw[0], (unsigned long)raw[1], (unsigned long)raw[2]);
        printf("[E25SNAP] UNTAG PP=0x%lx DISP=0x%lx THR=0x%lx\n",
               (unsigned long)bases[0], (unsigned long)bases[1], (unsigned long)bases[2]);
        for (int k = 0; k < 3; k++) {
            uintptr_t b = bases[k];
            printf("[E25SNAP] DUMP %s base=0x%lx raw=0x%lx len=0x%zx\n",
                   labels[k], (unsigned long)b, (unsigned long)raw[k], lens[k]);
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/%s",dir,files[k]);
            FILE* fp = fopen(fpath,"wb");
            if (!b || !is_readable(b)) { printf("[E25SNAP] DUMP %s <不可读>\n", labels[k]);
                if(fp) fclose(fp); continue; }
            /* 逐 16B 写,遇不可读页填 0 保证文件长度固定便于离线解析 */
            unsigned char zero[16] = {0};
            for (size_t off = 0; off < lens[k]; off += 16) {
                const unsigned char* src = (is_readable(b+off) && is_readable(b+off+15))
                                           ? (const unsigned char*)(b+off) : zero;
                if (fp) fwrite(src, 1, 16, fp);
                if (off < 0x800 && src != zero) {
                    uint64_t w0 = *(const uint64_t*)src, w1 = *(const uint64_t*)(src+8);
                    printf("[E25SNAP] MEM %s 0x%lx+0x%03zx: %016lx %016lx\n",
                           labels[k], (unsigned long)b, off,
                           (unsigned long)w0, (unsigned long)w1);
                }
            }
            if (fp) { fclose(fp); printf("[E25SNAP] WROTE %s (%zu bytes)\n", fpath, lens[k]); }
        }
        /* E31: THR+0x670 指向 native Isolate/类表。Unicorn 不模拟 ARM64 top-byte-ignore,
         * 这里额外 dump 去 tag 后的区域,并记录 raw/untag 值供离线回放做 tag 归一化。 */
        uintptr_t thr670_raw = 0, thr670_untag = 0, native_base = 0;
        uintptr_t cls670_raw = 0, cls670_untag = 0, class_base = 0;
        uintptr_t thr78_raw = 0, thr78_untag = 0, native3_base = 0;
        size_t native_len = 0, class_len = 0, native3_len = 0;
        if (bases[2] && is_readable(bases[2] + 0x670 + 7)) {
            thr670_raw = *(volatile uintptr_t*)(bases[2] + 0x670);
            thr670_untag = thr670_raw & 0x00FFFFFFFFFFFFFFULL;
            if (thr670_untag && is_readable(thr670_untag) &&
                is_readable(thr670_untag + 0x18 + 7)) {
                native_base = (thr670_untag - 0x1000) & ~((uintptr_t)0xFFF);
                native_len = 0x8000;
                char fpath[512]; snprintf(fpath, sizeof(fpath), "%s/e25_native.bin", dir);
                FILE* fp = fopen(fpath, "wb");
                unsigned char zero[16] = {0};
                for (size_t off = 0; off < native_len; off += 16) {
                    const unsigned char* src =
                        (is_readable(native_base + off) && is_readable(native_base + off + 15))
                        ? (const unsigned char*)(native_base + off) : zero;
                    if (fp) fwrite(src, 1, 16, fp);
                }
                if (fp) { fclose(fp); printf("[E25SNAP] WROTE %s (%zu bytes)\n", fpath, native_len); }
                printf("[E25SNAP] NATIVE thr+0x670 raw=0x%lx untag=0x%lx base=0x%lx len=0x%zx\n",
                       (unsigned long)thr670_raw, (unsigned long)thr670_untag,
                       (unsigned long)native_base, native_len);
                uint64_t w0 = *(volatile uint64_t*)(thr670_untag + 0x18);
                printf("[E25SNAP] NATIVE 0x%lx+0x18: 0x%lx\n",
                       (unsigned long)thr670_untag, (unsigned long)w0);
                /* 再下一层:类表(0x7b9088/0x7b9090 用 cid 索引它) */
                cls670_raw = (uintptr_t)w0;
                cls670_untag = cls670_raw & 0x00FFFFFFFFFFFFFFULL;
                if (cls670_untag && is_readable(cls670_untag) &&
                    is_readable(cls670_untag + 0x1000 + 7)) {
                    class_base = (cls670_untag - 0x1000) & ~((uintptr_t)0xFFF);
                    class_len = 0x20000;
                    char fpath[512]; snprintf(fpath, sizeof(fpath), "%s/e25_native2.bin", dir);
                    FILE* fp = fopen(fpath, "wb");
                    unsigned char zero[16] = {0};
                    for (size_t off = 0; off < class_len; off += 16) {
                        const unsigned char* src =
                            (is_readable(class_base + off) && is_readable(class_base + off + 15))
                            ? (const unsigned char*)(class_base + off) : zero;
                        if (fp) fwrite(src, 1, 16, fp);
                    }
                    if (fp) { fclose(fp); printf("[E25SNAP] WROTE %s (%zu bytes)\n", fpath, class_len); }
                    printf("[E25SNAP] CLASS raw=0x%lx untag=0x%lx base=0x%lx len=0x%zx\n",
                           (unsigned long)cls670_raw, (unsigned long)cls670_untag,
                           (unsigned long)class_base, class_len);
                } else {
                    printf("[E25SNAP] CLASS 目标不可读 raw=0x%lx untag=0x%lx\n",
                           (unsigned long)cls670_raw, (unsigned long)cls670_untag);
                }
            } else {
                printf("[E25SNAP] NATIVE thr+0x670 目标不可读 raw=0x%lx untag=0x%lx\n",
                       (unsigned long)thr670_raw, (unsigned long)thr670_untag);
            }
        }
        /* E31b: THR+0x78 指向的 native 结构(0x6b7218 读 +0x768) */
        if (bases[2] && is_readable(bases[2] + 0x78 + 7)) {
            thr78_raw = *(volatile uintptr_t*)(bases[2] + 0x78);
            thr78_untag = thr78_raw & 0x00FFFFFFFFFFFFFFULL;
            if (thr78_untag && is_readable(thr78_untag) &&
                is_readable(thr78_untag + 0x768 + 7)) {
                native3_base = (thr78_untag - 0x1000) & ~((uintptr_t)0xFFF);
                native3_len = 0x8000;
                char fpath[512]; snprintf(fpath, sizeof(fpath), "%s/e25_native3.bin", dir);
                FILE* fp = fopen(fpath, "wb");
                unsigned char zero[16] = {0};
                for (size_t off = 0; off < native3_len; off += 16) {
                    const unsigned char* src =
                        (is_readable(native3_base + off) && is_readable(native3_base + off + 15))
                        ? (const unsigned char*)(native3_base + off) : zero;
                    if (fp) fwrite(src, 1, 16, fp);
                }
                if (fp) { fclose(fp); printf("[E25SNAP] WROTE %s (%zu bytes)\n", fpath, native3_len); }
                printf("[E25SNAP] THR78 raw=0x%lx untag=0x%lx base=0x%lx len=0x%zx\n",
                       (unsigned long)thr78_raw, (unsigned long)thr78_untag,
                       (unsigned long)native3_base, native3_len);
            }
        }
        /* E32: dump TPIDR_EL0 指向的 native TLS 块。libflutter 0x8d98e8
         * 用 mrs x23,tpidr_el0 / ldr x8,[x23,#0x28] 取 Dart 线程上下文;
         * 原回放未设置系统寄存器,x23=0 导致 READ_UNMAPPED 0x28。 */
        uintptr_t tls_base = (uintptr_t)g_tpidr_el0;
        uintptr_t tls_page = tls_base ? (tls_base & ~((uintptr_t)0xFFF)) : 0;
        size_t tls_len = 0x2000;
        if (tls_base) {
            char fpath[512]; snprintf(fpath, sizeof(fpath), "%s/e25_tls.bin", dir);
            FILE* fp = fopen(fpath, "wb");
            unsigned char zero[16] = {0};
            for (size_t off = 0; off < tls_len; off += 16) {
                const unsigned char* src =
                    (is_readable(tls_page + off) && is_readable(tls_page + off + 15))
                    ? (const unsigned char*)(tls_page + off) : zero;
                if (fp) fwrite(src, 1, 16, fp);
            }
            if (fp) { fclose(fp); printf("[E25SNAP] WROTE %s (%zu bytes)\n", fpath, tls_len); }
            printf("[E25SNAP] TLS tpidr_el0=0x%lx page=0x%lx len=0x%zx +0x28=%s\n",
                   (unsigned long)tls_base, (unsigned long)tls_page, tls_len,
                   is_readable(tls_base + 0x28 + 7) ? "readable" : "unreadable");
            if (is_readable(tls_base + 0x28 + 7))
                printf("[E25SNAP] TLS+0x28=0x%lx\n",
                       (unsigned long)*(volatile uintptr_t*)(tls_base + 0x28));
        }
        /* E32b: dump libflutter.so 两段 RW PT_LOAD 的运行时内容。
         * 离线 ELF 只能提供静态 .data/.bss(0 填充),而 VM 初始化会写入
         * 大量全局游标/类表/句柄。0x93a278 读 [global+8] 在回放中为 0,
         * 属于这一类运行时全局缺口。 */
        uintptr_t flutter_rw1_vaddr = FAEE_RW1_VADDR, flutter_rw2_vaddr = FAEE_RW2_VADDR;
        size_t flutter_rw1_len = FAEE_RW1_LEN, flutter_rw2_len = FAEE_RW2_LEN;
        if (g_bias_flutter) {
            dump_span_zeros(dir, "e25_flutter_rw1.bin",
                            g_bias_flutter + flutter_rw1_vaddr, flutter_rw1_len);
            dump_span_zeros(dir, "e25_flutter_rw2.bin",
                            g_bias_flutter + flutter_rw2_vaddr, flutter_rw2_len);
            printf("[E25SNAP] FLUTTER_RW1 0x%lx+0x%x len=0x%zx val@0x620=%s\n",
                   (unsigned long)(g_bias_flutter + flutter_rw1_vaddr), 0,
                   flutter_rw1_len, "dumped");
            printf("[E25SNAP] FLUTTER_RW2 0x%lx+0x%x len=0x%zx val@0x620=0x%lx\n",
                   (unsigned long)(g_bias_flutter + flutter_rw2_vaddr), 0,
                   flutter_rw2_len,
                   (unsigned long)*(volatile uintptr_t*)(g_bias_flutter + FAEE_FLUTTER_GLOBAL));
        }
        /* E32e: libflutter RW 段 tagged native 指针闭包。 */
        uintptr_t rwptr_bases[128] = {0};
        size_t rwptr_lens[128] = {0};
        int rwptr_count = 0;
        if (g_bias_flutter) {
            dump_rw_tagged_targets(dir, g_bias_flutter + flutter_rw1_vaddr,
                                   flutter_rw1_len, rwptr_bases, rwptr_lens,
                                   &rwptr_count, 128);
            dump_rw_tagged_targets(dir, g_bias_flutter + flutter_rw2_vaddr,
                                   flutter_rw2_len, rwptr_bases, rwptr_lens,
                                   &rwptr_count, 128);
            printf("[E25SNAP] RW_TAGGED_TARGETS count=%d\n", rwptr_count);
        }
        /* E32d: Isolate+0x20 也保存 tagged native 指针。0x9394b8 读
         * [iso+0x20 target + 0x7f8],该目标位于 thr+0x670 dump 之前,
         * 因此单独覆盖一段,避免为了一个大区间重复映射已存在页。 */
        uintptr_t iso20_raw = 0, iso20_untag = 0, iso20_base = 0;
        size_t iso20_len = 0;
        if (thr670_untag && is_readable(thr670_untag + 0x20 + 7)) {
            iso20_raw = *(volatile uintptr_t*)(thr670_untag + 0x20);
            iso20_untag = iso20_raw & 0x00FFFFFFFFFFFFFFULL;
            if (iso20_untag && is_readable(iso20_untag) &&
                is_readable(iso20_untag + 0x800 + 7)) {
                iso20_base = (iso20_untag - 0x1000) & ~((uintptr_t)0xFFF);
                iso20_len = 0x8000;
                dump_span_zeros(dir, "e25_iso20.bin", iso20_base, iso20_len);
                printf("[E25SNAP] ISO20 raw=0x%lx untag=0x%lx base=0x%lx len=0x%zx\n",
                       (unsigned long)iso20_raw, (unsigned long)iso20_untag,
                       (unsigned long)iso20_base, iso20_len);
            } else {
                printf("[E25SNAP] ISO20 目标不可读 raw=0x%lx untag=0x%lx\n",
                       (unsigned long)iso20_raw, (unsigned long)iso20_untag);
            }
        }
        /* E32c: libflutter RW 全局 0xab6620 在运行时被初始化为
         * tagged native 指针(本次 0xb400...)。0x93a278 会直接 [x10,#8],
         * Unicorn 不做 TBI,因此同时记录 raw/untag 并 dump 目标区域。 */
        uintptr_t fg6620_raw = 0, fg6620_untag = 0, fg6620_base = 0;
        size_t fg6620_len = 0;
        if (g_bias_flutter && is_readable(g_bias_flutter + FAEE_FLUTTER_GLOBAL + 7)) {
            fg6620_raw = *(volatile uintptr_t*)(g_bias_flutter + FAEE_FLUTTER_GLOBAL);
            fg6620_untag = fg6620_raw & 0x00FFFFFFFFFFFFFFULL;
            if (fg6620_untag && is_readable(fg6620_untag) &&
                is_readable(fg6620_untag + 0x100 + 7)) {
                fg6620_base = (fg6620_untag - 0x1000) & ~((uintptr_t)0xFFF);
                fg6620_len = 0x8000;
                dump_span_zeros(dir, "e25_flutter_g6620.bin", fg6620_base, fg6620_len);
                printf("[E25SNAP] FLUTTER_G6620 raw=0x%lx untag=0x%lx base=0x%lx len=0x%zx\n",
                       (unsigned long)fg6620_raw, (unsigned long)fg6620_untag,
                       (unsigned long)fg6620_base, fg6620_len);
            } else {
                printf("[E25SNAP] FLUTTER_G6620 目标不可读 raw=0x%lx untag=0x%lx\n",
                       (unsigned long)fg6620_raw, (unsigned long)fg6620_untag);
            }
        }
        /* U9 跨设备：一级窗口 + THR/native/iso20/fg6620 作为种子，
         * 再跟随窗口内的 tagged 指针补抓二级页。 */
        {
            uintptr_t seed_b[128] = {0};
            size_t seed_l[128] = {0};
            int seed_n = 0;
            for (int i = 0; i < rwptr_count && seed_n < 128; i++) {
                seed_b[seed_n] = rwptr_bases[i];
                seed_l[seed_n] = rwptr_lens[i];
                seed_n++;
            }
            const uintptr_t extra_b[] = { bases[2], native_base, class_base,
                                          native3_base, iso20_base, fg6620_base };
            const size_t extra_l[] = { lens[2], native_len, class_len,
                                       native3_len, iso20_len, fg6620_len };
            for (size_t i = 0; i < sizeof(extra_b)/sizeof(extra_b[0]) && seed_n < 128; i++) {
                if (extra_b[i] && extra_l[i]) {
                    seed_b[seed_n] = extra_b[i];
                    seed_l[seed_n] = extra_l[i];
                    seed_n++;
                }
            }
            dump_tagged_targets_from_windows(dir, seed_b, seed_l, seed_n,
                                             rwptr_bases, rwptr_lens,
                                             &rwptr_count, 128);
        }
        /* 元数据文件: 供离线反序列化器读取 */
        {
            char fpath[512]; snprintf(fpath,sizeof(fpath),"%s/e25_meta.txt",dir);
            FILE* fp=fopen(fpath,"w");
            if(fp){
                fprintf(fp,"schema=e25.snapshot/v1\n");
                fprintf(fp,"libapp_sha_hint=device\n");
                fprintf(fp,"bias_app=0x%lx\n",(unsigned long)g_bias_app);
                fprintf(fp,"bias_flutter=0x%lx\n",(unsigned long)g_bias_flutter);
                fprintf(fp,"heap_base=0x%lx\n",(unsigned long)hb);
                fprintf(fp,"closure=0x%lx\n",(unsigned long)target_closure);
                fprintf(fp,"entry_vaddr=0x%lx\n",(unsigned long)(func_entry-g_bias_app));
                fprintf(fp,"x21_raw=0x%lx\nx21_untag=0x%lx\n",(unsigned long)raw[1],(unsigned long)bases[1]);
                fprintf(fp,"x26_raw=0x%lx\nx26_untag=0x%lx\n",(unsigned long)raw[2],(unsigned long)bases[2]);
                fprintf(fp,"x27_raw=0x%lx\nx27_untag=0x%lx\n",(unsigned long)raw[0],(unsigned long)bases[0]);
                fprintf(fp,"x15_sp=0x%lx\n",(unsigned long)g_snap_regs[3]);
                /* E34: 卡点现场 PC + 栈窗口,供从 trap 精确恢复回放 */
                fprintf(fp,"snap_pc=0x%lx\nsnap_stack_base=0x%lx\nsnap_stack_len=0x%x\n",
                        (unsigned long)g_snap_pc, (unsigned long)g_snap_stack_base,
                        g_snap_stack_base ? SNAP_STACK_LEN : 0);
                fprintf(fp,"dart_stack_base=0x%lx\ndart_stack_len=0x%x\n",
                        (unsigned long)g_dart_stack_base,
                        g_dart_stack_base ? SNAP_STACK_LEN : 0);
                fprintf(fp,"lse_flag_vaddr=0x%lx\n",
                        (unsigned long)FAEE_LSE_FLAG_ADDR);
                if (g_tpidr_el0)
                    fprintf(fp,"iso_pre_base=0x%lx\n",
                            (unsigned long)((g_tpidr_el0 & 0xFFFFFFFFFF000000ULL) - 0x1000000));
                fprintf(fp,"heapobj_count=%zu\n", g_snap_heapobj_count);
                for (size_t k = 0; k < g_snap_heapobj_count; k++)
                    fprintf(fp,"hobj%02d_base=0x%lx\n", (int)k,
                            (unsigned long)g_snap_heapobj_bases[k]);
                for (int i = 0; i < 31; i++)
                    fprintf(fp,"full_x%d=0x%lx\n", i, (unsigned long)g_snap_all[i]);
                fprintf(fp,"len_pp=0x%zx\nlen_dispatch=0x%zx\nlen_thr=0x%zx\n",
                        lens[0],lens[1],lens[2]);
                fprintf(fp,"thr670_raw=0x%lx\nthr670_untag=0x%lx\n",
                        (unsigned long)thr670_raw, (unsigned long)thr670_untag);
                fprintf(fp,"native_base=0x%lx\nnative_len=0x%zx\n",
                        (unsigned long)native_base, native_len);
                fprintf(fp,"cls670_raw=0x%lx\ncls670_untag=0x%lx\n",
                        (unsigned long)cls670_raw, (unsigned long)cls670_untag);
                fprintf(fp,"class_base=0x%lx\nclass_len=0x%zx\n",
                        (unsigned long)class_base, class_len);
                fprintf(fp,"thr78_raw=0x%lx\nthr78_untag=0x%lx\n",
                        (unsigned long)thr78_raw, (unsigned long)thr78_untag);
                fprintf(fp,"native3_base=0x%lx\nnative3_len=0x%zx\n",
                        (unsigned long)native3_base, native3_len);
                fprintf(fp,"tls_base=0x%lx\ntls_page=0x%lx\ntls_len=0x%zx\n",
                        (unsigned long)tls_base, (unsigned long)tls_page, tls_len);
                fprintf(fp,"flutter_rw1_vaddr=0x%lx\nflutter_rw1_len=0x%zx\n",
                        (unsigned long)flutter_rw1_vaddr, flutter_rw1_len);
                fprintf(fp,"flutter_rw2_vaddr=0x%lx\nflutter_rw2_len=0x%zx\n",
                        (unsigned long)flutter_rw2_vaddr, flutter_rw2_len);
                fprintf(fp,"flutter_g6620_raw=0x%lx\nflutter_g6620_untag=0x%lx\n",
                        (unsigned long)fg6620_raw, (unsigned long)fg6620_untag);
                fprintf(fp,"flutter_g6620_base=0x%lx\nflutter_g6620_len=0x%zx\n",
                        (unsigned long)fg6620_base, fg6620_len);
                fprintf(fp,"iso20_raw=0x%lx\niso20_untag=0x%lx\n",
                        (unsigned long)iso20_raw, (unsigned long)iso20_untag);
                fprintf(fp,"iso20_base=0x%lx\niso20_len=0x%zx\n",
                        (unsigned long)iso20_base, iso20_len);
                fprintf(fp,"rwptr_count=%d\n", rwptr_count);
                for (int i = 0; i < rwptr_count; i++) {
                    fprintf(fp,"rwptr%d_base=0x%lx\nrwptr%d_len=0x%zx\n",
                            i, (unsigned long)rwptr_bases[i], i, rwptr_lens[i]);
                }
                fclose(fp);
                printf("[E25SNAP] WROTE %s\n", fpath);
            }
        }
        /* 额外:PP getter 0x2bde10 读取的槽 (PP+0x1c0a8) */
        if (bases[0]) {
            uintptr_t slot_addr = bases[0] + 0x1c0a8;
            if (is_readable(slot_addr))
                printf("[E25SNAP] PPSLOT 0x2bde10 slot=0x%lx val=0x%lx\n",
                       (unsigned long)slot_addr, (unsigned long)*(volatile uint64_t*)slot_addr);
        }
        /* E26:在 E25 三块表快照之上,补 PP 指向的堆对象引用图 */
        if (do_graph) dump_pp_object_graph(dir, bases[0], hb, bases[2]);
        printf("[E25SNAP] DONE\n");
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ---- 诊断阶段：内存取证 ---- */
    if(strcmp(stage,"diag")==0){
        printf("\n===== DIAG v4 取证 =====\n");
        uint64_t vm_slen = 0, iso_slen = 0, vm_doff = 0, iso_doff = 0;
        decode_stream("VM", g_vm_data, &vm_slen, &vm_doff);
        decode_stream("ISO", g_iso_data, &iso_slen, &iso_doff);
        ro_forensics("VM", g_vm_data, g_iso_data, vm_slen, g_vm_instr_sz,
                     173);
        ro_forensics("ISO", g_iso_data, g_vm_instr, iso_slen, g_iso_instr_sz,
                     61069);
        printf("\n----- ISO_INSTR 头部 0x00-0x80 -----\n");
        dump_mem("ISO_INSTR", g_iso_instr, 0x80);
        inspect_vm_group();
        scan_for_itable();
        inspect_objectstore();
        code_forensics();
        reverse_pc_probe();
        scan_memory();
        printf("===== DIAG 结束，进入 Invoke 复现（带 SIGSEGV 捕获）=====\n");
    }

    /* ---- probe: 批量验证库 URL 是否在快照 library 列表 ---- */
    if(strcmp(stage,"probe")==0 && argc>3){
        FN(S_ENTER_SCOPE,Dart_EnterScope_fn)();
        FILE* fp=fopen(argv[3],"r");
        if(!fp){printf("[FAEE-FAIL] 打不开 %s\n",argv[3]);return 1;}
        char line[512]; int nf=0,nm=0;
        while(fgets(line,sizeof(line),fp)){
            size_t l=strlen(line);
            while(l&&(line[l-1]=='\n'||line[l-1]=='\r')) line[--l]=0;
            if(!l) continue;
            Dart_Handle u=FN(S_NEWSTR,Dart_NewStr_fn)(line);
            Dart_Handle lib=FN(S_LOOKUP_LIB,Dart_LookupLibrary_fn)(u);
            if(FN(S_IS_ERROR,Dart_IsError_fn)(lib)){ nm++; }
            else { nf++; printf("FOUND %s\n",line); }
        }
        fclose(fp);
        printf("[PROBE] 总计 found=%d miss=%d\n",nf,nm);
        FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();
        return 0;
    }

    /* ---- e5: Library dictionary 前景解剖（名字混淆判定）----
     * Library untagged 布局(3.11.5, compressed ptr, header 8B):
     *   name@+8  url@+0xc  private_key@+0x10  dictionary@+0x14
     *   metadata@+0x18  toplevel_class@+0x1c
     * Array: type_arguments@+8 length@+0xc(Smi) data@+0x10(4B/元素)
     * String: hash@+8 length@+0xc(Smi) data@+0x10(OneByteString) */
    if(strcmp(stage,"e5")==0){
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL; /* BSS: Object::null() */
        const char* libname=(argc>3)?argv[3]:"package:localsend_app/main.dart";
        FN(S_ENTER_SCOPE,Dart_EnterScope_fn)();
        Dart_Handle lh=FN(S_NEWSTR,Dart_NewStr_fn)(libname);
        Dart_Handle lib=FN(S_LOOKUP_LIB,Dart_LookupLibrary_fn)(lh);
        if(FN(S_IS_ERROR,Dart_IsError_fn)(lib)){
            printf("[E5-FAIL] 查库失败 %s: %s\n",libname,FN(S_GET_ERROR,Dart_GetError_fn)(lib));
            FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();return 1;
        }
        uintptr_t nul=*(uintptr_t*)(g_bias_flutter+NULL_SENTINEL);
        uintptr_t base=nul&0xFFFFFFFF00000000ULL;
        uintptr_t libp=*(uintptr_t*)lib;
        printf("[E5] heap_base_hi=0x%llx null=0x%llx library=0x%llx\n",
               (unsigned long long)base,(unsigned long long)nul,(unsigned long long)libp);
        uintptr_t lu=libp-1;
        uint32_t* f=(uint32_t*)lu;
        printf("[E5] library tags=0x%08x cid=%u\n",f[0],(f[0]>>12)&0xFFFFF);
        printf("[E5] name=%08x url=%08x pkey=%08x dict=%08x meta=%08x topcls=%08x\n",
               f[2],f[3],f[4],f[5],f[6],f[7]);

        /* 先解 url 字符串验证布局正确性，并记录 OneByteString 的 cid */
        uint32_t scid=0xFFFFFFFF;
        {
            uint32_t uc=f[3];
            if((uc&1)&&(uc!=nul)){
                uintptr_t uu=(base|uc)-1;
                uint32_t tags=*(uint32_t*)uu;
                scid=(tags>>12)&0xFFFFF;
                printf("[E5] url obj @0x%llx cid=%u 头部hexdump:\n",(unsigned long long)uu,scid);
                for(int r=0;r<0x20;r+=16){
                    printf("      +%02x:",r);
                    for(int k=0;k<16;k++) printf(" %02x",((const uint8_t*)uu)[r+k]);
                    printf("  |");
                    for(int k=0;k<16;k++){char c=((const char*)uu)[r+k];putchar(c>=0x20&&c<0x7f?c:'.');}
                    printf("|\n");
                }
                int32_t sl8=(int32_t)(*(uint32_t*)(uu+8))>>1;
                int32_t slc=(int32_t)(*(uint32_t*)(uu+0xc))>>1;
                printf("[E5] len@+8=%d  len@+0xc=%d\n",sl8,slc);
                printf("[E5] data@+0xc: \"%.40s\"\n",(const char*)(uu+0xc));
                printf("[E5] data@+0x10: \"%.40s\"\n",(const char*)(uu+0x10));
            } else printf("[E5] url 解析异常 raw=%08x\n",uc);
        }

        /* 解 name / pkey / topcls，验证各字段 */
        {
            const char* names[3]={"name","pkey","topcls"};
            uint32_t vals[3]={f[2],f[4],f[7]};
            for(int i=0;i<3;i++){
                uint32_t v=vals[i];
                if(!((v&1)&&(base|v)!=nul)){printf("[E5] %s = null/smi %08x\n",names[i],v);continue;}
                uintptr_t eu=(base|v)-1;
                uint32_t tags=*(uint32_t*)eu;
                uint32_t cid=(tags>>12)&0xFFFFF;
                int32_t sl=(int32_t)(*(uint32_t*)(eu+8))>>1;
                if(cid==scid&&sl>=0&&sl<255){
                    char buf[256];
                    for(int32_t k=0;k<sl;k++) buf[k]=((const char*)(eu+0x10))[k];
                    buf[sl]=0;
                    printf("[E5] %s cid=%u \"%s\"\n",names[i],cid,buf);
                } else printf("[E5] %s cid=%u len?=%d @0x%llx\n",names[i],cid,sl,(unsigned long long)eu);
            }
        }

        /* 解 dictionary：键(名字字符串)+值(Function/Field) 交替 */
        uint32_t dc=f[5];
        {
            uintptr_t du=(base|dc)-1;
            uint32_t dtags=*(uint32_t*)du;
            int32_t dlen=(int32_t)(*(uint32_t*)(du+0xc))>>1;   /* Array: length@+0xc */
            printf("[E5] dictionary cid=%u len@+0xc=%d\n",(dtags>>12)&0xFFFFF,dlen);
            if(dlen>0&&dlen<100000){
                int shown=0;
                for(int32_t i=0;i<dlen&&shown<60;i++){
                    uint32_t e=*(uint32_t*)(du+0x10+4*i);
                    if((base|e)==nul){ printf("  dict[%d] null\n",i); shown++; continue; }
                    if(!(e&1)){ printf("  dict[%d] smi=%d\n",i,(int32_t)e>>1); shown++; continue; }
                    uintptr_t eu=(base|e)-1;
                    uint32_t tags=*(uint32_t*)eu;
                    uint32_t cid=(tags>>12)&0xFFFFF;
                    /* Class(5)/Function(7)/Field(11): name 分别在 +8 / +0x18 / +8 */
                    if (cid == 5 || cid == 7 || cid == 11) {
                        uint32_t nc = *(uint32_t*)(eu + ((cid == 7) ? 0x18 : 8));
                        const char* kind = (cid == 5) ? "Class" : (cid == 7) ? "Func" : "Field";
                        if ((nc & 1) && (base | nc) != nul) {
                            uintptr_t nu=(base|nc)-1;
                            int32_t sl=(int32_t)(*(uint32_t*)(nu+8))>>1;
                            char buf[128];
                            int32_t sn=(sl>=0&&sl<120)?sl:120;
                            for(int32_t k=0;k<sn;k++) buf[k]=((const char*)(nu+0x10))[k];
                            buf[sn]=0;
                            int nf = -1;
                            if (cid == 7) {
                                uint32_t sg = *(uint32_t*)(eu + 0x20);
                                if ((sg & 1) && (base | sg) != nul) {
                                    uintptr_t su = (base | sg) - 1;
                                    uint32_t sc = (*(uint32_t*)su >> 12) & 0xFFFFF;
                                    if (sc == 16) { uint32_t in = *(uint32_t*)(su + 0xc); su = (base | in) - 1; sc = (*(uint32_t*)su >> 12) & 0xFFFFF; }
                                    if (sc == 50) { uint32_t pk = *(uint32_t*)(su + 0x30); nf = (pk >> 2) & 0x3FFF; }
                                }
                            }
                            printf("  dict[%d] %s \"%s\"%s\n",i,kind,buf,
                                   cid == 7 ? (nf >= 0 ? (nf == 2 ? "  <<< 2 ARGS" : "") : "") : "");
                            if (cid == 7 && nf >= 0 && nf <= 3)
                                printf("      sig num_fixed=%d\n", nf);
                        } else printf("  dict[%d] %s name=null/smi %08x\n",i,kind,nc);
                    } else printf("  dict[%d] cid=%u @0x%llx\n",i,cid,(unsigned long long)eu);
                    shown++;
                }
                printf("[E5] 共显示 %d 个元素（上限 60）\n",shown);
            }
        }
        FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();
        return 0;
    }

    /* ============================================================================
     * E9.1 —— 合法调用基准：用官方 Dart_LookupLibrary + Dart_Invoke 调用一个
     * 已具有 Native Entry Point 资格的真实 Dart 函数（如 dart:core::identityHashCode）。
     * 全程零堆扫描、零元数据修改、零伪造。
     *
     * 用法:
     *   faee_host <dir> e9base <libUrl> <fnName> [i:<int>|s:<str>|...]
     * ============================================================================ */
    if (strcmp(stage, "e9base") == 0) {
        const char* libname = (argc > 3) ? argv[3] : "dart:core";
        const char* fnname  = (argc > 4) ? argv[4] : "identityHashCode";
        printf("\n[E9.1] ===== 合法调用基准（官方 API，零伪造）=====\n");
        printf("[E9.1] target = %s::%s\n", libname, fnname);
        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();

        int nargs = 0;
        Dart_Handle av[4] = {0};
        char argbuf[8][64];
        for (int i = 0; i < 4 && (5 + i) < argc; i++) {
            const char* a = argv[5 + i];
            if (strncmp(a, "i:", 2) == 0) av[nargs] = FN(S_NEWINT, Dart_NewInt_fn)(strtoll(a + 2, NULL, 10));
            else if (strncmp(a, "b:", 2) == 0) av[nargs] = FN(S_NEWBOOL, Dart_NewBool_fn)(atoi(a + 2) ? 1 : 0);
            else av[nargs] = FN(S_NEWSTR, Dart_NewStr_fn)(a + (strncmp(a, "s:", 2) == 0 ? 2 : 0));
            snprintf(argbuf[nargs], sizeof(argbuf[nargs]), "%s", a);
            nargs++;
        }
        printf("[E9.1] target = %s::%s  nargs=%d\n", libname, fnname, nargs);

        Dart_Handle lh = FN(S_NEWSTR, Dart_NewStr_fn)(libname);
        Dart_Handle lib = FN(S_LOOKUP_LIB, Dart_LookupLibrary_fn)(lh);
        if (FN(S_IS_ERROR, Dart_IsError_fn)(lib)) {
            printf("[E9.1-FAIL] Dart_LookupLibrary: %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(lib));
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        printf("[E9.1] Dart_LookupLibrary(%s) = OK\n", libname);
        printf("[E9.1] Dart_IsLibrary = %d\n", (int)FN(S_IS_LIB, Dart_IsLib_fn)(lib));
        Dart_Handle uh = FN(S_LIB_URL, Dart_Unary_fn)(lib);
        const char* us = NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(uh, &us);
        printf("[E9.1] Dart_LibraryUrl = \"%s\"\n", us ? us : "?");

        for (int i = 0; i < nargs; i++)
            printf("[E9.1]   arg[%d] = %s\n", i, argbuf[i]);

        Dart_Handle fh = FN(S_NEWSTR, Dart_NewStr_fn)(fnname);
        printf("[E9.1] Dart_Invoke(%s, %s, %d) ...\n", libname, fnname, nargs); fflush(stdout);
        Dart_Handle res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fh, nargs, nargs ? av : NULL);
        printf("[E9.1] Invoke returned\n"); fflush(stdout);
        if (FN(S_IS_ERROR, Dart_IsError_fn)(res)) {
            printf("[E9.1-FAIL] %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(res));
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        /* 按真实类型复核返回值 */
        if (FN(S_IS_INTEGER, Dart_IsX_fn)(res)) {
            int64_t v = 0; FN(S_INT_TO_I64, Dart_IntToI64_fn)(res, &v);
            printf("[E9.1] result: integer = %lld\n", (long long)v);
        } else if (FN(S_IS_STRING, Dart_IsX_fn)(res)) {
            const char* cs = NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(res, &cs);
            printf("[E9.1] result: string = \"%s\"\n", cs ? cs : "?");
        } else if (FN(S_IS_NULL, Dart_IsX_fn)(res)) {
            printf("[E9.1] result: null\n");
        } else {
            printf("[E9.1] result: <other handle>\n");
        }
        Dart_Handle ts = FN(S_TOSTR, Dart_ToString_fn)(res);
        if (!FN(S_IS_ERROR, Dart_IsError_fn)(ts)) {
            const char* cs = NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(ts, &cs);
            printf("[E9.1] result.ToString() = \"%s\"\n", cs ? cs : "?");
        }
        printf("[E9.1-PASS] 真实 Library -> 真实 Function -> 合法调用 -> 真实参数 -> 真实返回值 闭环成立\n");
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ============================================================================
     * E9.3 —— 间接调用取证：扫堆找真实 Closure 对象(cid=57)，
     * 读其 function@+0x14 -> Function，列出名字/入口/has_pragma/owner library。
     * 只读取证，不构造 Closure、不改任何对象。argv[3] 可作为名字子串过滤。
     * 用法: faee_host <dir> e9closure [nameSubstr]
     * ============================================================================ */
    if (strcmp(stage, "e9closure") == 0) {
        const char* filter = (argc > 3) ? argv[3] : "";
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        g_nregs = 0; parse_maps();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        printf("\n[E9.3] ===== Closure 对象取证（只读）=====\n");
        printf("[E9.3] heap_base=0x%lx filter=\"%s\"\n", (unsigned long)hb, filter);
        typedef struct { char nm[128]; uintptr_t entry; int hpragma; int hcode;
                         uint32_t cptr; uint32_t owner; char lib[160]; int n; } CENT;
        static CENT ctbl[4096]; int ntbl = 0, total = 0, nsegv = 0;
        for (int r = 0; r < g_nregs; r++) {
            uintptr_t st = g_regs[r].start, en = g_regs[r].end;
            if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
            if (en - st > 512u * 1024 * 1024) continue;
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; nsegv++; continue; }
            for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en; p += 4) {
                uint32_t v = *(uint32_t*)p;
                if (!(v & 1)) continue;
                uintptr_t ob = (hb | (uintptr_t)v) - 1;
                if (!is_readable(ob) || !is_readable(ob + 0x30)) continue;
                if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 57) continue;   /* Closure */
                total++;
                uint32_t fc = *(uint32_t*)(ob + 0x14);                     /* Closure.function */
                if (!(fc & 1)) continue;
                uintptr_t fu = (hb | (uintptr_t)fc) - 1;
                if (!is_readable(fu) || !is_readable(fu + 0x40)) continue;
                if (((*(uint32_t*)fu >> 12) & 0xFFFFF) != 7) continue;     /* Function */
                char nm[128]; nm[0] = 0;
                e6_read_string(hb, nul0, *(uint32_t*)(fu + 0x18), nm, sizeof(nm));
                if (filter[0] && strstr(nm, filter) == NULL) continue;
                uint32_t ktag = *(uint32_t*)(fu + 0x30);
                int hpragma = (int)((ktag >> 26) & 1);
                uint32_t codc = *(uint32_t*)(fu + 0x2c);
                int hcode = (codc & 1) && is_readable((hb | (uintptr_t)codc) - 1);
                /* owner -> Class -> library url */
                uint32_t own = *(uint32_t*)(fu + 0x1c);
                char lurl[160]; lurl[0] = 0;
                if ((own & 1) && is_readable((hb | own) - 1)) {
                    uintptr_t ou = (hb | own) - 1;
                    if (((*(uint32_t*)ou >> 12) & 0xFFFFF) == 5) {
                        uint32_t lc = *(uint32_t*)(ou + 0x24);
                        if ((lc & 1) && is_readable((hb | lc) - 1) && is_readable((hb | lc) - 1 + 0x40)) {
                            uint32_t uc = *(uint32_t*)((hb | lc) - 1 + 0xc);
                            e6_read_string(hb, nul0, uc, lurl, sizeof(lurl));
                        }
                    }
                }
                int found = 0;
                for (int k = 0; k < ntbl; k++)
                    if (ctbl[k].cptr == fc) { ctbl[k].n++; found = 1; break; }
                if (!found && ntbl < 4096) {
                    strncpy(ctbl[ntbl].nm, nm, 127); ctbl[ntbl].nm[127] = 0;
                    ctbl[ntbl].entry = *(uintptr_t*)(fu + 8);
                    ctbl[ntbl].hpragma = hpragma; ctbl[ntbl].hcode = hcode;
                    ctbl[ntbl].cptr = fc; ctbl[ntbl].owner = own; ctbl[ntbl].n = 1;
                    strncpy(ctbl[ntbl].lib, lurl, 159); ctbl[ntbl].lib[159] = 0;
                    ntbl++;
                }
            }
            g_scan_active = 0;
        }
        printf("[E9.3] Closure 实例 %d 个，去重 %d 个（按 function），SEGV段 %d\n", total, ntbl, nsegv);
        for (int k = 0; k < ntbl; k++)
            printf("[E9.3]   %-40s fn=%08x entry=0x%lx prag=%d code=%d x%d lib=%s\n",
                   ctbl[k].nm, ctbl[k].cptr, (unsigned long)ctbl[k].entry,
                   ctbl[k].hpragma, ctbl[k].hcode, ctbl[k].n,
                   ctbl[k].lib[0] ? ctbl[k].lib : "?");
        return 0;
    }

    /* ============================================================================
     * E13.4 —— 同一进程内交叉执行 + 多轮稳定性（纯只读）。
     * 找到真实 _parseEntry Closure 后，在同一 EnterScope 内对多组输入交叉调用
     * N 轮，每轮用 e13_decode_entry 只读解码四字段。验证结果不依赖分配地址、
     * 堆布局或测试顺序。argv[3]=轮数, argv[4..]=s:<str> 输入列表。
     * ============================================================================ */
    if (strcmp(stage, "e13multi") == 0) {
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        int rounds = (argc > 3) ? atoi(argv[3]) : 3;
        if (rounds < 1 || rounds > 20) rounds = 3;
        int ninputs = 0; char inputs[16][256];
        for (int i=4; i<argc && ninputs<16; i++) {
            const char* a = argv[i];
            if (strncmp(a,"s:",2)==0) { snprintf(inputs[ninputs],sizeof(inputs[ninputs]),"%s",a+2); ninputs++; }
        }
        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();
        g_nregs = 0; parse_maps();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        printf("\n[E13multi] rounds=%d inputs=%d heap_base=0x%lx\n", rounds, ninputs, (unsigned long)hb);
        uintptr_t best_closure = 0; char best_nm[128]={0};
        for (int r=0; r<g_nregs && !best_closure; r++) {
            uintptr_t st=g_regs[r].start, en=g_regs[r].end;
            if (hb && (st<hb || st>=hb+0x100000000ULL)) continue;
            if (en-st>512u*1024*1024) continue;
            g_scan_active=1;
            if (sigsetjmp(g_scan_jmp,1)!=0) { g_scan_active=0; continue; }
            for (uintptr_t p=(st+3)&~(uintptr_t)3; p+4<=en && !best_closure; p+=4) {
                uint32_t v=*(uint32_t*)p;
                if (!(v&1)) continue;
                uintptr_t ob=(hb|(uintptr_t)v)-1;
                if (!is_readable(ob)||!is_readable(ob+0x30)) continue;
                if (((*(uint32_t*)ob>>12)&0xFFFFF)!=57) continue;
                uint32_t fc=*(uint32_t*)(ob+0x14);
                if (!(fc&1)) continue;
                uintptr_t fu=(hb|(uintptr_t)fc)-1;
                if (!is_readable(fu)||!is_readable(fu+0x40)) continue;
                if (((*(uint32_t*)fu>>12)&0xFFFFF)!=7) continue;
                char nm[128]; nm[0]=0;
                e6_read_string(hb,nul0,*(uint32_t*)(fu+0x18),nm,sizeof(nm));
                if (strstr(nm,"_parseEntry")==NULL) continue;
                best_closure=hb|(uintptr_t)v;
                strncpy(best_nm,nm,sizeof(best_nm)-1);
            }
            g_scan_active=0;
        }
        if (!best_closure) {
            printf("[E13multi-FAIL] 找不到 _parseEntry Closure\n");
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        printf("[E13multi] closure=%s obj=0x%llx\n", best_nm, (unsigned long long)best_closure);
        uintptr_t cslot=best_closure;
        Dart_Handle ch=faee_handle_from_object(best_closure,&cslot);
        for (int rd=1; rd<=rounds; rd++) {
            printf("[E13multi] ===== ROUND %d =====\n", rd);
            for (int j=0; j<ninputs; j++) {
                int idx = (rd%2==0) ? (ninputs-1-j) : j;   /* 偶数轮逆序，打乱顺序 */
                Dart_Handle av = FN(S_NEWSTR, Dart_NewStr_fn)(inputs[idx]);
                Dart_Handle res = FN(S_INVOKE_CLOSURE, Dart_InvokeClosure_fn)(ch, 1, &av);
                if (FN(S_IS_ERROR, Dart_IsError_fn)(res)) {
                    printf("[E13multi] r%d[%d] ERROR %s\n", rd, idx, FN(S_GET_ERROR, Dart_GetError_fn)(res));
                    continue;
                }
                char tag[64]; snprintf(tag,sizeof(tag),"E13multi r%d[%d]",rd,idx);
                e13_decode_entry(hb,nul0,res,tag);
            }
        }
        printf("[E13multi-PASS] 同进程交叉执行 %d 轮 x %d 输入完成\n", rounds, ninputs);
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ============================================================================
     * E9.3b —— 间接调用验证：取堆中真实 Closure 对象，构造合法 Dart_Handle
     * (LocalHandle 槽，与 E8 同理)，用官方 Dart_InvokeClosure 调用。
     * 源码依据: dart_api_impl.cc:4791 Dart_InvokeClosure 不检查 VerifyEntryPoint，
     * 只 IsCallable + AreValidArguments(DartEntry::ResolveCallable)。
     * 用法: faee_host <dir> e9invoke <nameSubstr> [i:<n>|s:<str> ...]
     * ============================================================================ */
    if (strcmp(stage, "e9invoke") == 0) {
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        const char* want = (argc > 3) ? argv[3] : "typeOf";
        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();
        g_nregs = 0; parse_maps();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        printf("\n[E9.3b] ===== 真实 Closure 间接调用（Dart_InvokeClosure，零伪造）=====\n");
        printf("[E9.3b] want=\"%s\" heap_base=0x%lx\n", want, (unsigned long)hb);

        uint32_t best_cp = 0; uintptr_t best_closure = 0;
        int best_nfix = -1; char best_nm[128] = {0};
        int best_value = -1;
        int nseen = 0, nsegv = 0;
        for (int r = 0; r < g_nregs && !best_closure; r++) {
            uintptr_t st = g_regs[r].start, en = g_regs[r].end;
            if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
            if (en - st > 512u * 1024 * 1024) continue;
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; nsegv++; continue; }
            for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en && !best_closure; p += 4) {
                uint32_t v = *(uint32_t*)p;
                if (!(v & 1)) continue;
                uintptr_t ob = (hb | (uintptr_t)v) - 1;
                if (!is_readable(ob) || !is_readable(ob + 0x30)) continue;
                if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 57) continue;   /* Closure */
                uint32_t fc = *(uint32_t*)(ob + 0x14);                     /* function */
                if (!(fc & 1)) continue;
                uintptr_t fu = (hb | (uintptr_t)fc) - 1;
                if (!is_readable(fu) || !is_readable(fu + 0x40)) continue;
                if (((*(uint32_t*)fu >> 12) & 0xFFFFF) != 7) continue;
                char nm[128]; nm[0] = 0;
                e6_read_string(hb, nul0, *(uint32_t*)(fu + 0x18), nm, sizeof(nm));
                if (strstr(nm, want) == NULL) continue;
                nseen++;
                /* 真实签名参数个数 */
                int nfix = -1;
                uint32_t sc = *(uint32_t*)(fu + 0x20);
                if ((sc & 1) && faee_cid(hb, sc) == FAEE_CID_FUNCTIONTYPE) {
                    nfix = (int)((*(uint32_t*)((hb | sc) - 1 + 0x30) >> 2) & 0x3FFF);
                } else if ((sc & 1) && faee_cid(hb, sc) == FAEE_CID_WSR) {
                    uint32_t inner = *(uint32_t*)((hb | sc) - 1 + 0xc);
                    if ((inner & 1) && faee_cid(hb, inner) == FAEE_CID_FUNCTIONTYPE)
                        nfix = (int)((*(uint32_t*)((hb | inner) - 1 + 0x30) >> 2) & 0x3FFF);
                }
                printf("[E9.3b] candidate Closure=0x%llx fn=%08x name=%s nfix=%d\n",
                       (unsigned long long)hb | (uintptr_t)v, fc, nm, nfix);
                if (!best_closure) {
                    best_closure = hb | (uintptr_t)v; best_cp = fc; best_nfix = nfix;
                    strncpy(best_nm, nm, sizeof(best_nm) - 1);
                    /* E10.1: 用精确解析器算真实值参数个数 */
                    uintptr_t ftu = faee_func_signature(hb, fu);
                    if (ftu) {
                        FAEE_SIG sg; faee_parse_signature(hb, ftu, &sg);
                        printf("[E9.3b]   精确签名: type_params=%d implicit=%d fixed=%d optional=%d"
                               " named=%d => 值参数=%d\n",
                               sg.type_params, sg.num_implicit, sg.num_fixed,
                               sg.num_optional, sg.has_named, sg.value_params);
                        best_value = sg.value_params;
                    }
                }
            }
            g_scan_active = 0;
        }
        if (!best_closure) {
            printf("[E9.3b-FAIL] 堆中找不到名字含 \"%s\" 的真实 Closure（候选 %d）\n", want, nseen);
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        printf("[E9.3b] selected Closure ObjectPtr=0x%llx name=%s nfix=%d\n",
               (unsigned long long)best_closure, best_nm, best_nfix);

        /* 构造 Closure 的 Dart_Handle（LocalHandle 等价槽） */
        uintptr_t slot = best_closure;
        Dart_Handle ch = faee_handle_from_object(best_closure, &slot);
        printf("[E9.3b] Dart_IsError(closure)=%d\n", (int)FN(S_IS_ERROR, Dart_IsError_fn)(ch));

        /* 实参个数：n:<count> 显式覆盖，否则用精确解析出的值参数个数
         * (num_fixed - num_implicit)，这是 VM AreValidArgumentCounts 的口径。 */
        int arg0 = 4;
        int nargs = (best_value >= 0 && best_value <= 4) ? best_value : 0;
        if (argc > 4 && strncmp(argv[4], "n:", 2) == 0) {
            nargs = atoi(argv[4] + 2); arg0 = 5;
            if (nargs < 0 || nargs > 4) nargs = 0;
        }
        Dart_Handle av[4] = {0};
        char abuf[4][64];
        int supplied = 0;
        for (int i = 0; i < nargs && (arg0 + i) < argc; i++) {
            const char* a = argv[arg0 + i];
            if (strncmp(a, "i:", 2) == 0) av[i] = FN(S_NEWINT, Dart_NewInt_fn)(strtoll(a + 2, NULL, 10));
            else if (strncmp(a, "b:", 2) == 0) av[i] = FN(S_NEWBOOL, Dart_NewBool_fn)(atoi(a + 2) ? 1 : 0);
            else av[i] = FN(S_NEWSTR, Dart_NewStr_fn)(a + (strncmp(a, "s:", 2) == 0 ? 2 : 0));
            snprintf(abuf[i], sizeof(abuf[i]), "%s", a);
            supplied++;
        }
        for (int i = supplied; i < nargs; i++) {
            /* 未提供则用空字符串（Instance），避免非 Instance 类型错误 */
            av[i] = FN(S_NEWSTR, Dart_NewStr_fn)("");
            snprintf(abuf[i], sizeof(abuf[i]), "(auto)");
        }
        for (int i = 0; i < nargs; i++) printf("[E9.3b]   arg[%d]=%s\n", i, abuf[i]);

        printf("[E9.3b] Dart_InvokeClosure(%s, %d args) ...\n", best_nm, nargs); fflush(stdout);
        Dart_Handle res = FN(S_INVOKE_CLOSURE, Dart_InvokeClosure_fn)(ch, nargs, nargs ? av : NULL);
        printf("[E9.3b] InvokeClosure returned\n"); fflush(stdout);
        if (FN(S_IS_ERROR, Dart_IsError_fn)(res)) {
            printf("[E9.3b-FAIL] %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(res));
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        if (FN(S_IS_INTEGER, Dart_IsX_fn)(res)) {
            int64_t v = 0; FN(S_INT_TO_I64, Dart_IntToI64_fn)(res, &v);
            printf("[E9.3b] result: integer = %lld\n", (long long)v);
        } else if (FN(S_IS_STRING, Dart_IsX_fn)(res)) {
            const char* cs = NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(res, &cs);
            printf("[E9.3b] result: string = \"%s\"\n", cs ? cs : "?");
        } else if (FN(S_IS_NULL, Dart_IsX_fn)(res)) {
            printf("[E9.3b] result: null\n");
        } else printf("[E9.3b] result: <other>\n");
        Dart_Handle ts = FN(S_TOSTR, Dart_ToString_fn)(res);
        if (!FN(S_IS_ERROR, Dart_IsError_fn)(ts)) {
            const char* cs = NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(ts, &cs);
            printf("[E9.3b] result.ToString() = \"%s\"\n", cs ? cs : "?");
        }
        /* E12: dump 返回对象原始布局（FAEE_DUMP=1），用于确定 AOT 字段偏移。纯只读。 */
        if (getenv("FAEE_DUMP")) {
            uintptr_t op = *(uintptr_t*)res;   /* LocalHandle->ptr() = tagged ObjectPtr */
            uintptr_t u  = op - 1;
            printf("[E12] result tagged=0x%llx untagged=0x%llx cid=%d\n",
                   (unsigned long long)op, (unsigned long long)u,
                   (int)((*(uint32_t*)u >> 12) & 0xFFFFF));
            for (int i=0;i<12;i++)
                printf("[E12]   +0x%02x = 0x%08x\n", i*4, *(uint32_t*)(u+i*4));
            /* 对前 8 个槽尝试解码：压缩指针 -> 真实对象 -> ToString（纯只读） */
            for (int off=4; off<=0x20; off+=4) {
                uint32_t c = *(uint32_t*)(u+off);
                if (c & 1) {
                    uintptr_t fo = (hb | (uintptr_t)c) - 1;
                    if (!is_readable(fo) || !is_readable(fo+0x10)) {
                        printf("[E12]   +0x%02x -> ptr 0x%08x unreadable\n", off, c);
                        continue;
                    }
                    uintptr_t fslot = fo;
                    Dart_Handle fh = faee_handle_from_object(fo, &fslot);
                    Dart_Handle ft = FN(S_TOSTR, Dart_ToString_fn)(fh);
                    if (FN(S_IS_ERROR, Dart_IsError_fn)(ft)) {
                        printf("[E12]   +0x%02x -> ptr 0x%08x cid=%d ToString ERR\n", off, c,
                               (int)((*(uint32_t*)fo >> 12) & 0xFFFFF));
                    } else {
                        const char* cs=NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(ft,&cs);
                        printf("[E12]   +0x%02x -> ptr 0x%08x cid=%d ToString=\"%s\"\n", off, c,
                               (int)((*(uint32_t*)fo >> 12) & 0xFFFFF), cs?cs:"?");
                    }
                } else {
                    printf("[E12]   +0x%02x -> SmI %d\n", off, (int)(c>>1));
                }
            }
            /* E13.2: 字段级只读解码。栈槽 handle 对 new-space 子对象不可靠（E12 已证实
             * ToString 返回垃圾数字），故改用 e6_read_string 直接按压缩指针读内存，
             * 不构造任何 handle、不改任何对象/元数据。 */
            char tbuf[512];
            uint32_t cat = *(uint32_t*)(u+0x08);
            uint32_t scp = *(uint32_t*)(u+0x0c);
            uint32_t brk = *(uint32_t*)(u+0x10);
            uint32_t txt = *(uint32_t*)(u+0x14);
            printf("[E13] +0x08 category ptr=0x%08x cid=%d\n", cat, faee_cid(hb,cat));
            printf("[E13] +0x0c scopes   ptr=0x%08x cid=%d\n", scp, faee_cid(hb,scp));
            printf("[E13] +0x10 breaking ptr=0x%08x cid=%d\n", brk, faee_cid(hb,brk));
            printf("[E13] +0x14 text     ptr=0x%08x cid=%d\n", txt, faee_cid(hb,txt));
            int tlen = e6_read_string(hb, nul0, txt, tbuf, sizeof(tbuf));
            printf("[E13] text=\"%s\" (len=%d, cid=%d)\n", tlen>=0?tbuf:"<decode-failed>", tlen, faee_cid(hb,txt));
            /* breaking: Bool 单例(cid=63)，value_ 在 +0x08（UntaggedBool 源码） */
            uintptr_t bu = (hb | (uintptr_t)brk) - 1;
            int bval = is_readable(bu+0x10) ? (int)(*(uint8_t*)(bu+0x08)) : -1;
            printf("[E13] breaking=%d (bool cid=%d ptr=0x%08x value_byte=%d)\n",
                   bval, faee_cid(hb,brk), brk, bval);
            /* category: 用户 enum 实例(cid=10325)。enum 实例字段 index 通常在 +0x08。
             * 先 dump 槽 + 打印各槽 SmI 解读，用多输入对照确定 index 偏移（不猜）。 */
            uintptr_t cu = (hb | (uintptr_t)cat) - 1;
            printf("[E13] category cid=%d slots:", faee_cid(hb,cat));
            for (int k=0;k<8;k++) printf(" +0x%02x=0x%08x", k*4, *(uint32_t*)(cu+k*4));
            printf("\n");
            for (int k=1;k<6;k++) {
                uint32_t cv = *(uint32_t*)(cu+k*4);
                if (!(cv&1)) printf("[E13]   category +0x%02x SmI=%d\n", k*4, (int)(cv>>1));
            }
            /* scopes: GrowableObjectArray(cid=92): length@+0x0c(SmI), data@+0x10(ArrayPtr)
             * Array(cid=90/91): length@+0x0c(SmI), elements@+0x10 */
            uintptr_t su = (hb | (uintptr_t)scp) - 1;
            int32_t slen = is_readable(su+0x10) ? ((int32_t)(*(uint32_t*)(su+0x0c))>>1) : -1;
            printf("[E13] scopes cid=%d len=%d\n", faee_cid(hb,scp), slen);
            if (slen>0 && slen<16) {
                uint32_t dcp = *(uint32_t*)(su+0x10);
                uintptr_t dau = (hb | (uintptr_t)dcp) - 1;
                if (is_readable(dau+0x10)) {
                    int32_t dlen = (int32_t)(*(uint32_t*)(dau+0x0c))>>1;
                    printf("[E13]   scopes.data cid=%d len=%d\n", faee_cid(hb,dcp), dlen);
                    for (int k=0;k<dlen && k<8;k++) {
                        uint32_t ec = *(uint32_t*)(dau+0x10+k*4);
                        char ebuf[256]; int el = e6_read_string(hb,nul0,ec,ebuf,sizeof(ebuf));
                        printf("[E13]   scopes[%d] cid=%d str=\"%s\"\n", k, faee_cid(hb,ec), el>=0?ebuf:"<non-str>");
                    }
                }
            }
        }
        /* E12: 可选读取返回对象的真实字段（FAEE_FIELDS=1），用于业务结果逐字段对比。
         * 只读 Dart_GetField + Dart_ToString，不改对象、不伪造元数据。 */
        if (getenv("FAEE_FIELDS")) {
            static const char* kFields[] = {"category","scopes","breaking","text"};
            printf("[E12] ---- 读取返回对象真实字段（Dart_GetField，只读）----\n");
            for (unsigned k=0;k<sizeof(kFields)/sizeof(kFields[0]);k++) {
                Dart_Handle fnh = FN(S_NEWSTR, Dart_NewStr_fn)(kFields[k]);
                if (FN(S_IS_ERROR, Dart_IsError_fn)(fnh)) {
                    printf("[E12] %s: name handle ERROR %s\n", kFields[k], FN(S_GET_ERROR, Dart_GetError_fn)(fnh));
                    continue;
                }
                Dart_Handle fv = FN(S_GET_FIELD, Dart_GetField_fn)(res, fnh);
                if (FN(S_IS_ERROR, Dart_IsError_fn)(fv)) {
                    printf("[E12] %s: GetField ERROR %s\n", kFields[k], FN(S_GET_ERROR, Dart_GetError_fn)(fv));
                    continue;
                }
                Dart_Handle fts = FN(S_TOSTR, Dart_ToString_fn)(fv);
                if (FN(S_IS_ERROR, Dart_IsError_fn)(fts)) {
                    printf("[E12] %s: ToString ERROR %s\n", kFields[k], FN(S_GET_ERROR, Dart_GetError_fn)(fts));
                    continue;
                }
                const char* cs=NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(fts,&cs);
                printf("[E12] %s = %s\n", kFields[k], cs?cs:"?");
            }
        }
        printf("[E9.3b-PASS] 真实 Closure -> Dart_InvokeClosure -> 真实返回值（未改任何元数据）\n");
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ============================================================================
     * E10.1/E10.2 —— 闭包签名精确解析 + 自动发现
     * 扫堆中所有真实 Closure，用精确 FunctionType 解析器输出每个闭包 function 的
     * 完整签名（类型参数/隐式/固定/可选/命名/值参数个数/参数类型），并按库名过滤。
     * 只读取证。argv[3]=名字子串（可空），argv[4]=库名子串（可空）。
     * 用法: faee_host <dir> e10sig [nameSubstr] [libSubstr]
     * ============================================================================ */
    if (strcmp(stage, "e10sig") == 0) {
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        const char* want = (argc > 3) ? argv[3] : "";
        const char* wlib = (argc > 4) ? argv[4] : "";
        g_nregs = 0; parse_maps();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        printf("\n[E10.1] ===== 闭包精确签名解析（只读）=====\n");
        printf("[E10.1] name_filter=\"%s\" lib_filter=\"%s\"\n", want, wlib);
        typedef struct { uint32_t fc; char nm[96]; char lib[144];
                         int tp, imp, fx, opt, named, val, npt, ptcid;
                         int hpragma, hcode; int n; } SENT;
        static SENT t[2048]; int nt = 0, total = 0, nsegv = 0;
        for (int r = 0; r < g_nregs; r++) {
            uintptr_t st = g_regs[r].start, en = g_regs[r].end;
            if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
            if (en - st > 512u * 1024 * 1024) continue;
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; nsegv++; continue; }
            for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en; p += 4) {
                uint32_t v = *(uint32_t*)p;
                if (!(v & 1)) continue;
                uintptr_t ob = (hb | (uintptr_t)v) - 1;
                if (!is_readable(ob) || !is_readable(ob + 0x30)) continue;
                if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 57) continue;   /* Closure */
                total++;
                uint32_t fc = *(uint32_t*)(ob + 0x14);
                if (!(fc & 1)) continue;
                uintptr_t fu = (hb | (uintptr_t)fc) - 1;
                if (!is_readable(fu) || !is_readable(fu + 0x40)) continue;
                if (((*(uint32_t*)fu >> 12) & 0xFFFFF) != 7) continue;
                char nm[96]; nm[0] = 0;
                e6_read_string(hb, nul0, *(uint32_t*)(fu + 0x18), nm, sizeof(nm));
                if (want[0] && strstr(nm, want) == NULL) continue;
                /* owner -> library url */
                uint32_t own = *(uint32_t*)(fu + 0x1c);
                char lurl[144]; lurl[0] = 0;
                if ((own & 1) && is_readable((hb | own) - 1)) {
                    uintptr_t ou = (hb | own) - 1;
                    if (((*(uint32_t*)ou >> 12) & 0xFFFFF) == 5) {
                        uint32_t lc = *(uint32_t*)(ou + 0x24);
                        if ((lc & 1) && is_readable((hb | lc) - 1) && is_readable((hb | lc) - 1 + 0x40)) {
                            e6_read_string(hb, nul0, *(uint32_t*)((hb | lc) - 1 + 0xc), lurl, sizeof(lurl));
                        }
                    }
                }
                if (wlib[0] && strstr(lurl, wlib) == NULL) continue;
                /* 精确签名 */
                FAEE_SIG sg; memset(&sg, 0, sizeof(sg));
                uintptr_t ftu = faee_func_signature(hb, fu);
                if (ftu) faee_parse_signature(hb, ftu, &sg);
                uint32_t ktag = *(uint32_t*)(fu + 0x30);
                int found = 0;
                for (int k = 0; k < nt; k++) if (t[k].fc == fc) { t[k].n++; found = 1; break; }
                if (!found && nt < 2048) {
                    t[nt].fc = fc; strncpy(t[nt].nm, nm, 95); t[nt].nm[95] = 0;
                    strncpy(t[nt].lib, lurl, 143); t[nt].lib[143] = 0;
                    t[nt].tp = sg.type_params; t[nt].imp = sg.num_implicit;
                    t[nt].fx = sg.num_fixed; t[nt].opt = sg.num_optional;
                    t[nt].named = sg.has_named; t[nt].val = sg.value_params;
                    t[nt].npt = sg.nparam_types;
                    t[nt].ptcid = sg.pt_cid;
                    t[nt].hpragma = (int)((ktag >> 26) & 1);
                    t[nt].hcode = ((*(uint32_t*)(fu + 0x2c) & 1) &&
                                  is_readable((hb | (uintptr_t)*(uint32_t*)(fu + 0x2c)) - 1)) ? 1 : 0;
                    t[nt].n = 1; nt++;
                }
            }
            g_scan_active = 0;
        }
        printf("[E10.1] Closure 实例 %d，去重 function %d，SEGV段 %d\n", total, nt, nsegv);
        printf("[E10.1] %-36s %-4s %-4s %-4s %-4s %-4s %-4s %-4s %-5s %-4s %s\n",
               "name", "tparam", "impl", "fixed", "opt", "named", "VALUE", "ntype", "ptcid", "prag", "lib");
        for (int k = 0; k < nt; k++)
            printf("[E10.1]   %-36s %-4d %-4d %-4d %-4d %-4d %-4d %-4d %-5d %-4d %s\n",
                   t[k].nm, t[k].tp, t[k].imp, t[k].fx, t[k].opt, t[k].named,
                   t[k].val, t[k].npt, t[k].ptcid, t[k].hpragma, t[k].lib[0] ? t[k].lib : "?");
        return 0;
    }

    /* ============================================================================
     * E8.1 —— 独立诊断阶段：只构造堆 Library 的 Dart_Handle，绝不调用任何函数
     * E8   —— 在 E8.1 通过后，检查目标 Function 元数据，再尝试 Dart_Invoke
     *
     * 用法:
     *   faee_host <dir> e81 <libUrl> [fnName]
     *   faee_host <dir> e8  <libUrl> <fnName> [arg1] [arg2]
     * ============================================================================ */
    if (strcmp(stage, "e81") == 0 || strcmp(stage, "e8") == 0) {
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        const char* libname = (argc > 3) ? argv[3]
                            : "package:localsend_app/util/fingerprint_alphabet.dart";
        const char* fnname  = (argc > 4) ? argv[4] : "fingerprintToIcons";
        int do_invoke = (strcmp(stage, "e8") == 0);

        printf("\n[E8] ===== %s =====\n",
               do_invoke ? "E8: Handle + Function 元数据 + 实际调用" : "E8.1: 仅构造 Handle（不调用任何函数）");
        printf("[E8] target library = %s\n", libname);
        printf("[E8] target function = %s\n", fnname);

        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();

        /* --- [0] 对照：官方 LookupLibrary 能否查到该库 --- */
        {
            Dart_Handle lh = FN(S_NEWSTR, Dart_NewStr_fn)(libname);
            Dart_Handle lk = FN(S_LOOKUP_LIB, Dart_LookupLibrary_fn)(lh);
            if (FN(S_IS_ERROR, Dart_IsError_fn)(lk))
                printf("[E8.0] Dart_LookupLibrary => ERROR: %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(lk));
            else
                printf("[E8.0] Dart_LookupLibrary => OK（本轮无需堆路径）\n");
        }

        /* --- [1] 扫堆：Function -> owner(Class) -> Class.library -> Library.url --- */
        g_nregs = 0; parse_maps();
        uintptr_t nul = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul & 0xFFFFFFFF00000000ULL;
        uint32_t lc32 = 0, fn_c = 0;
        int n_fn = 0, n_segv = 0;
        printf("[E8.1] heap_base=0x%llx null=0x%llx 开始扫堆...\n",
               (unsigned long long)hb, (unsigned long long)nul);
        print_module_base("libapp.so");
        print_module_base("libflutter.so");

        for (int r = 0; r < g_nregs; r++) {
            uintptr_t st = g_regs[r].start, en = g_regs[r].end;
            if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
            if (en - st > 512u * 1024 * 1024) continue;
            g_scan_active = 1;
            if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; n_segv++; continue; }
            for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en; p += 4) {
                uint32_t v = *(uint32_t*)p;
                if (!(v & 1)) continue;
                uintptr_t ob = (hb | (uintptr_t)v) - 1;
                if (ob + 1 == nul || !is_readable(ob) || !is_readable(ob + 0x40)) continue;
                if (faee_cid(hb, v) != FAEE_CID_FUNCTION) continue;
                uint32_t oc = *(uint32_t*)(ob + 0x1c);          /* Function.owner */
                int ocid = faee_cid(hb, oc);
                if (ocid != FAEE_CID_CLASS) continue;            /* 顶层 Class 或 patch */
                uintptr_t ou = (hb | (uintptr_t)oc) - 1;
                if (!is_readable(ou) || !is_readable(ou + 0x40)) continue;
                uint32_t lc = *(uint32_t*)(ou + 0x24);           /* Class.library */
                int lcid = faee_cid(hb, lc);
                if (lcid != FAEE_CID_LIBRARY) continue;
                uintptr_t lu = (hb | (uintptr_t)lc) - 1;
                if (!is_readable(lu) || !is_readable(lu + 0x40)) continue;
                char lurl[192]; lurl[0] = 0;
                e6_read_string(hb, nul, *(uint32_t*)(lu + 0xc), lurl, sizeof(lurl));
                if (strcmp(lurl, libname) != 0) continue;
                n_fn++;
                if (!lc32) lc32 = lc;
                if (!fn_c) {
                    char nm[128]; nm[0] = 0;
                    e6_read_string(hb, nul, *(uint32_t*)(ob + 0x18), nm, sizeof(nm));
                    if (strcmp(nm, fnname) == 0) fn_c = v;
                }
            }
            g_scan_active = 0;
        }
        printf("[E8.1] 属于该库的 Function 实例 %d 个（SEGV 段跳过 %d），命中 Library=%08x\n",
               n_fn, n_segv, lc32);
        if (!lc32) {
            printf("[E8.1-FAIL] 堆中找不到 url==%s 的 Library\n", libname);
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }

        /* --- [2] ObjectPtr -> Dart_Handle（LocalHandle 等价槽，见 faee_handle_from_object 注释）--- */
        uintptr_t lib_obj = hb | (uintptr_t)lc32;
        uintptr_t handle_slot = lib_obj;
        Dart_Handle lib = faee_handle_from_object(lib_obj, &handle_slot);
        printf("[E8.1] Dart_Handle: slot=%p, ObjectPtr=0x%llx (tagged)\n",
               (void*)&handle_slot, (unsigned long long)lib_obj);
        printf("[E8.1] 说明: 未做 ObjectPtr->Dart_Handle 强转；构造的是 LocalHandle 布局槽\n");

        /* --- [3] 用 VM API 验证 handle --- */
        int h_err = (int)FN(S_IS_ERROR, Dart_IsError_fn)(lib);
        int h_lib = (int)FN(S_IS_LIB, Dart_IsLib_fn)(lib);
        printf("[E8.1] Dart_IsError(handle)   = %d  (期望 0)\n", h_err);
        printf("[E8.1] Dart_IsLibrary(handle) = %d  (期望 1)\n", h_lib);
        Dart_Handle uh = FN(S_LIB_URL, Dart_Unary_fn)(lib);
        const char* urlstr = NULL;
        if (FN(S_IS_ERROR, Dart_IsError_fn)(uh)) {
            printf("[E8.1] Dart_LibraryUrl(handle) = ERROR: %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(uh));
        } else {
            FN(S_STR_TO_CSTR, Dart_StrToC_fn)(uh, &urlstr);
            printf("[E8.1] Dart_LibraryUrl(handle) = \"%s\"\n", urlstr ? urlstr : "(null)");
        }
        int url_ok = (urlstr && strcmp(urlstr, libname) == 0);
        printf("[E8.1] URL 与目标一致 = %d\n", url_ok);
        if (h_err || !h_lib || !url_ok) {
            printf("[E8.1-FAIL] Handle 未通过 VM 身份验证\n");
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        printf("[E8.1-PASS] 堆 Library 的 Dart_Handle 构造成功，且被 VM 认作合法 Library\n");

        /* E8.1 到此为止：不取字段、不取函数、不 Invoke */
        if (!do_invoke) {
            printf("[E8.1] 本阶段不调用任何函数，结束。\n");
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 0;
        }

        /* --- [4] E8: 目标 Function 元数据（只读，先不修改任何东西）--- */
        if (!fn_c) {
            printf("[E8-FAIL] 库里没找到名为 %s 的 Function（AOT 可能已剪枝删除对象）\n", fnname);
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        uintptr_t fu = (hb | (uintptr_t)fn_c) - 1;
        printf("[E8] Function 压缩指针=%08x 地址=0x%llx\n", fn_c, (unsigned long long)fu);
        char cn[128]; cn[0] = 0;
        e6_read_string(hb, nul, *(uint32_t*)(fu + 0x18), cn, sizeof(cn));
        uint32_t fowner = *(uint32_t*)(fu + 0x1c);
        uintptr_t cou = (hb | (uintptr_t)fowner) - 1;
        char oclass[128]; oclass[0] = 0;
        char olib[192]; olib[0] = 0;
        if (faee_cid(hb, fowner) == FAEE_CID_CLASS) {
            e6_read_string(hb, nul, *(uint32_t*)(cou + 8), oclass, sizeof(oclass));
            char ourl[192]; ourl[0] = 0;
            e6_read_string(hb, nul, *(uint32_t*)((hb | (uintptr_t)*(uint32_t*)(cou + 0x24)) - 1 + 0xc),
                           ourl, sizeof(ourl));
            strncpy(olib, ourl, sizeof(olib) - 1);
        }
        printf("[E8] name=%s owner(Class)=%s owner.library=\"%s\"\n", cn, oclass, olib);
        printf("[E8] entry_point=0x%llx unchecked_entry=0x%llx\n",
               (unsigned long long)*(uintptr_t*)(fu + 8),
               (unsigned long long)*(uintptr_t*)(fu + 0x10));
        uint32_t ktag = *(uint32_t*)(fu + 0x30);
        printf("[E8] kind_tag=%08x has_pragma(bit26)=%d  [只读，不伪造]\n",
               ktag, (int)((ktag >> 26) & 1));

        /* signature: cid 50=FunctionType, 16=WSR, 171=Null(被剪枝) */
        uint32_t sc = *(uint32_t*)(fu + 0x20);
        int scid = faee_cid(hb, sc);
        uintptr_t su = (hb | (uintptr_t)sc) - 1;
        printf("[E8] signature compressed=%08x cid=%d (%s)\n", sc, scid,
               scid == FAEE_CID_FUNCTIONTYPE ? "FunctionType" :
               scid == FAEE_CID_WSR ? "WeakSerializationReference" :
               scid == FAEE_CID_NULL ? "Null -> 签名已被 AOT 剪枝" : "未知");
        uintptr_t ftu = 0; uint32_t ftsig = 0;
        if (scid == FAEE_CID_FUNCTIONTYPE) {
            ftu = su; ftsig = sc;
        } else if (scid == FAEE_CID_WSR) {
            /* WSR 布局: target@+0x08, replacement@+0x0c。两个都打印，取真正是 FunctionType 的 */
            uint32_t t = *(uint32_t*)(su + 0x08), r = *(uint32_t*)(su + 0x0c);
            printf("[E8]   WSR.target@+0x08=%08x cid=%d ; WSR.replacement@+0x0c=%08x cid=%d\n",
                   t, faee_cid(hb, t), r, faee_cid(hb, r));
            if (faee_cid(hb, t) == FAEE_CID_FUNCTIONTYPE) { ftsig = t; ftu = (hb | (uintptr_t)t) - 1; }
            else if (faee_cid(hb, r) == FAEE_CID_FUNCTIONTYPE) { ftsig = r; ftu = (hb | (uintptr_t)r) - 1; }
        }
        if (!ftu) {
            printf("[E8-META-FAIL] 目标 Function 没有可用签名（cid=%d）；按约束不移植、不伪造元数据，停止。\n", scid);
            printf("[E8-META-FAIL] 因此不执行 Dart_Invoke。\n");
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        {
            uint32_t packed = *(uint32_t*)(ftu + 0x30);
            int nfixed = (int)((packed >> 2) & 0x3FFF);
            int nopt   = (int)((packed >> 16) & 0x3FFF);
            int nhasnamed = (int)((packed >> 1) & 1);
            int nimpl = (int)(packed & 1);
            printf("[E8] FunctionType: num_fixed=%d num_optional=%d has_named=%d num_implicit=%d\n",
                   nfixed, nopt, nhasnamed, nimpl);
            uint32_t arr = *(uint32_t*)(ftu + 0x28);            /* parameter_types */
            int ac = faee_cid(hb, arr);
            printf("[E8] parameter_types array cid=%d", ac);
            if (ac == FAEE_CID_ARRAY || ac == FAEE_CID_IMMUTABLEARRAY) {  /* Array / ImmutableArray */
                uintptr_t au = (hb | (uintptr_t)arr) - 1;
                int32_t alen = (int32_t)(*(uint32_t*)(au + 0x0c)) >> 1;  /* length@+0x0c */
                printf(" len=%d\n", alen);
                for (int k = 0; k < alen && k < 8; k++) {
                    uint32_t te = *(uint32_t*)(au + 0x10 + 4 * k);
                    int tc = faee_cid(hb, te);
                    int tclass = -1;
                    if (tc == 49) {                              /* Type: type_class_id 在 flags bits[3..] */
                        uintptr_t tu = (hb | (uintptr_t)te) - 1;
                        tclass = (int)((*(uint32_t*)(tu + 0x10) >> 3) & 0xFFFFF);
                    }
                    printf("[E8]   param[%d] compressed=%08x cid=%d%s\n", k, te, tc,
                           tclass >= 0 ? (tclass == FAEE_CID_NULL ? " (Null)" :
                                          tclass == 172 ? " (dynamic)" : " (class-id)") : "");
                    if (tclass >= 0) printf("[E8]     type_class_id=%d\n", tclass);
                }
            } else printf("\n");
            printf("[E8-META-PASS] 目标 Function 自身真实签名可用；值参数个数=%d（不做移植）\n",
                   nfixed - nimpl);
            printf("[E8] 注: has_pragma=%d；若为 0，VM VerifyEntryPoint 会拒绝，本阶段不改写该位。\n",
                   (int)((ktag >> 26) & 1));

            /* --- [5] 只有元数据检查全部通过，才真正 Invoke ---
             * 对照实验: FAEE_DICTPATCH=1 只把目标 Function 写回 Dictionary 的空槽，
             * 用于区分"NoSuchMethodError 来自字典被剪枝"还是"来自 Handle 无效"。
             * 该开关不碰 signature / kind_tag / has_pragma，不是函数元数据伪造。 */
            if (getenv("FAEE_DICTPATCH")) {
                uintptr_t lu2 = lib_obj - 1;
                uint32_t dc = *(uint32_t*)(lu2 + 0x14);
                uintptr_t du2 = (hb | (uintptr_t)dc) - 1;
                int32_t dlen = (int32_t)(*(uint32_t*)(du2 + 0xc)) >> 1;
                int filled = 0;
                printf("[E8] FAEE_DICTPATCH: dict_size=%d\n", dlen - 1);
                if (dlen > 1 && dlen <= 65536) {
                    for (int32_t i = 0; i < dlen - 1; i++) {
                        uint32_t e = *(uint32_t*)(du2 + 0x10 + 4 * i);
                        if (!(e & 1) || (hb | (uintptr_t)e) == nul) {
                            *(uint32_t*)(du2 + 0x10 + 4 * i) = fn_c; filled++;
                        }
                    }
                }
                printf("[E8] 已向空槽补入 %d 个名字查找项（不改函数元数据）\n", filled);
            } else {
                printf("[E8] 未做字典补洞（纯 E8）：预期 AOT 剪枝会让按名查找失败\n");
            }
            const char* a1 = (argc > 5) ? argv[5] : "";
            const char* a2 = (argc > 6) ? argv[6] : "";
            Dart_Handle fn_h = FN(S_NEWSTR, Dart_NewStr_fn)(fnname);
            Dart_Handle res;
            if (nfixed == 0) {
                printf("[E8] Dart_Invoke(%s, %s, 0 args) ...\n", libname, fnname); fflush(stdout);
                res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_h, 0, NULL);
            } else if (nfixed == 1) {
                Dart_Handle x = (strncmp(a1, "i:", 2) == 0)
                    ? FN(S_NEWINT, Dart_NewInt_fn)(strtoll(a1 + 2, NULL, 10))
                    : FN(S_NEWSTR, Dart_NewStr_fn)(a1);
                Dart_Handle av[1] = { x };
                printf("[E8] Dart_Invoke(%s, %s, 1 arg) ...\n", libname, fnname); fflush(stdout);
                res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_h, 1, av);
            } else {
                Dart_Handle x = FN(S_NEWSTR, Dart_NewStr_fn)(a1);
                Dart_Handle y = FN(S_NEWSTR, Dart_NewStr_fn)(a2);
                Dart_Handle av[2] = { x, y };
                printf("[E8] Dart_Invoke(%s, %s, 2 args) ...\n", libname, fnname); fflush(stdout);
                res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_h, 2, av);
            }
            printf("[E8] Invoke returned\n"); fflush(stdout);
            if (FN(S_IS_ERROR, Dart_IsError_fn)(res)) {
                printf("[E8-EXEC-FAIL] %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(res));
            } else {
                dump_handle("E8 result", res);
                Dart_Handle ts = FN(S_TOSTR, Dart_ToString_fn)(res);
                if (!FN(S_IS_ERROR, Dart_IsError_fn)(ts)) {
                    const char* cs = NULL; FN(S_STR_TO_CSTR, Dart_StrToC_fn)(ts, &cs);
                    printf("[E8] result.ToString()=\"%s\"\n", cs ? cs : "?");
                }
                printf("[E8-EXEC-PASS] 函数执行完成（返回非空 handle ≠ 业务逻辑正确，需按值复核）\n");
            }
        }
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ---- e6: 字典补洞 -> Dart_Invoke 执行 ----
     * 根因: AOT Precompiler::DropLibraryEntries 清空非 entry-point 顶层名字,
     *       Function 对象本体存活(owner==Library)。Dictionary 布局(object.cc):
     *       [entry0..entryN, Smi(used)], LookupEntry: hash%dict_size 线性探测。
     *       把目标 Function 写回空槽 -> Dart_Invoke 恢复命中。
     * Function 布局: entry_point@+8 name@+0x18 owner@+0x1c */
    if (strcmp(stage, "e6") == 0) {
        static const uintptr_t NULL_SENTINEL = FAEE_NULL_SENTINEL;
        const char* libname = (argc > 3) ? argv[3] : "package:localsend_app/main.dart";
        const char* fnname = (argc > 4) ? argv[4] : "main";
        const char* donorname = (argc > 5) ? argv[5] : "identityHashCode";

        /* @scan 模式: 全局扫所有 cid=7 Function，去重列名字（查 AOT 保留了哪些函数） */
        if (strcmp(fnname, "@scan") == 0) {
            g_nregs = 0; parse_maps();
            uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
            uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
            printf("[SCAN] heap_base=0x%lx nul=0x%lx 扫描所有 cid=7 Function...\n",
                   (unsigned long)hb, (unsigned long)nul0);
            print_module_base("libapp.so");
            print_module_base("libflutter.so");
            /* E9.1 只读诊断: 增加 has_pragma(kind_tag bit26) / has_code(code@+0x2c 非空)。
             * 仅扩展只读输出，不改任何调用逻辑、不写对象字段。 */
            typedef struct { char nm[128]; uint32_t owner; int n; uintptr_t entry; int sigcid; int nfix;
                             int has_pragma; int has_code; uint32_t cptr; } FNENT;
            static FNENT tbl[8192]; int ntbl = 0; int total = 0, nsegv = 0;
            for (int r = 0; r < g_nregs; r++) {
                uintptr_t st = g_regs[r].start, en = g_regs[r].end;
                if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
                if (en - st > 512u * 1024 * 1024) continue;
                g_scan_active = 1;
                if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; nsegv++; continue; }
                for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en; p += 4) {
                    uint32_t v = *(uint32_t*)p;
                    if (!(v & 1)) continue;
                    uintptr_t full = hb | (uintptr_t)v;
                    uintptr_t ob = full - 1;
                    if (!is_readable(ob) || !is_readable(ob + 0x40)) continue;
                    if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 7) continue;   /* Function */
                    total++;
                    char nm[128];
                    int rl = e6_read_string(hb, nul0, *(uint32_t*)(ob + 0x18), nm, sizeof(nm));
                    if (rl < 0) continue;
                    uint32_t own = *(uint32_t*)(ob + 0x1c);
                    /* 签名分析: Function+0x20 = signature (WSR 可能包一层) */
                    int sigcid = -1, nfix = -1;
                    {
                        uint32_t sc = *(uint32_t*)(ob + 0x20);
                        if (sc & 1) {
                            uintptr_t su = (hb | sc) - 1;
                            if (is_readable(su) && is_readable(su + 0x40)) {
                                sigcid = (*(uint32_t*)su >> 12) & 0xFFFFF;
                                if (sigcid == 16) {   /* WSR 包一层 -> 解包 */
                                    uint32_t inner = *(uint32_t*)(su + 0xc);
                                    if (inner & 1) {
                                        uintptr_t iu = (hb | inner) - 1;
                                        if (is_readable(iu) && is_readable(iu + 0x40)) {
                                            sigcid = (*(uint32_t*)iu >> 12) & 0xFFFFF;
                                            if (sigcid == 50) nfix = (*(uint32_t*)(iu + 0x30) >> 2) & 0x3FFF;
                                        }
                                    }
                                } else if (sigcid == 50) {
                                    nfix = (*(uint32_t*)(su + 0x30) >> 2) & 0x3FFF;
                                }
                            }
                        }
                    }
                    /* E9.1: kind_tag@+0x30 的 bit26 = has_pragma; code@+0x2c 非空 = HasCode */
                    uint32_t ktag = *(uint32_t*)(ob + 0x30);
                    int hpragma = (int)((ktag >> 26) & 1);
                    uint32_t codc = *(uint32_t*)(ob + 0x2c);
                    int hcode = (codc & 1) && is_readable((hb | (uintptr_t)codc) - 1);
                    int found = 0;
                    for (int k = 0; k < ntbl; k++)
                        if (tbl[k].owner == own && strcmp(tbl[k].nm, nm) == 0) { tbl[k].n++; if(hpragma)tbl[k].has_pragma=1; if(hcode)tbl[k].has_code=1; found = 1; break; }
                    if (!found && ntbl < 8192) { strncpy(tbl[ntbl].nm, nm, 127); tbl[ntbl].nm[127]=0; tbl[ntbl].owner=own; tbl[ntbl].n=1; tbl[ntbl].entry=*(uintptr_t*)(ob+8); tbl[ntbl].sigcid=sigcid; tbl[ntbl].nfix=nfix; tbl[ntbl].has_pragma=hpragma; tbl[ntbl].has_code=hcode; tbl[ntbl].cptr=v; ntbl++; }
                }
                g_scan_active = 0;
            }
            printf("[SCAN] Function 实例 %d 个, 去重 %d 个, SEGV段 %d\n", total, ntbl, nsegv);
            for (int k = 0; k < ntbl; k++)
                printf("[SCAN]   \"%s\" owner=%08x x%d prag=%d code=%d\n",
                       tbl[k].nm, tbl[k].owner, tbl[k].n, tbl[k].has_pragma, tbl[k].has_code);
            /* 附带: 每个 owner Class 的 name + library url（找目标函数的库） */
            if (argc > 6 && strcmp(argv[6], "@owners") == 0) {
                printf("\n[SCAN] ===== owner Class -> Library =====\n");
                for (int k = 0; k < ntbl; k++) {
                    uint32_t oc = tbl[k].owner;
                    if (!(oc & 1)) continue;
                    uintptr_t ou = (hb | oc) - 1;
                    if (!is_readable(ou) || !is_readable(ou + 0x40)) continue;
                    if (((*(uint32_t*)ou >> 12) & 0xFFFFF) != 5) continue;  /* Class */
                    char cn[96]; int cr = e6_read_string(hb, nul0, *(uint32_t*)(ou + 8), cn, sizeof(cn));
                    uint32_t lc = *(uint32_t*)(ou + 0x24);                   /* Class.library */
                    char lurl[160]; lurl[0] = 0;
                    if ((lc & 1) && is_readable((hb | lc) - 1)) {
                        uintptr_t lu2 = (hb | lc) - 1;
                        uint32_t uc = *(uint32_t*)(lu2 + 0xc);               /* Library.url */
                        e6_read_string(hb, nul0, uc, lurl, sizeof(lurl));
                    }
                    printf("[SCAN]   %-40s owner=%08x entry=0x%lx sigcid=%d nfix=%d prag=%d code=%d class=%-30s lib=%s\n",
                           tbl[k].nm, oc, (unsigned long)tbl[k].entry, tbl[k].sigcid, tbl[k].nfix,
                           tbl[k].has_pragma, tbl[k].has_code,
                           cr >= 0 ? cn : "?", lurl[0] ? lurl : "?");
                }
            }
            /* E9.1: @@pragma 只列 has_pragma=1 的候选（合法 Native Entry Point 基准池） */
            if (argc > 6 && strcmp(argv[6], "@@pragma") == 0) {
                printf("\n[SCAN] ===== has_pragma=1 候选（Native Entry Point 基准池）=====\n");
                int npr = 0;
                for (int k = 0; k < ntbl; k++) {
                    if (!tbl[k].has_pragma) continue;
                    uint32_t oc = tbl[k].owner;
                    char lurl[160]; lurl[0] = 0;
                    if ((oc & 1) && is_readable((hb | oc) - 1) && is_readable((hb | oc) - 1 + 0x40)) {
                        uintptr_t ou = (hb | oc) - 1;
                        if (((*(uint32_t*)ou >> 12) & 0xFFFFF) == 5) {
                            uint32_t lc = *(uint32_t*)(ou + 0x24);
                            if ((lc & 1) && is_readable((hb | lc) - 1)) {
                                uint32_t uc = *(uint32_t*)((hb | lc) - 1 + 0xc);
                                e6_read_string(hb, nul0, uc, lurl, sizeof(lurl));
                            }
                        }
                    }
                    printf("[SCAN]   %-44s prag=1 code=%d sigcid=%d nfix=%d fn=%08x owner=%08x lib=%s\n",
                           tbl[k].nm, tbl[k].has_code, tbl[k].sigcid, tbl[k].nfix, tbl[k].cptr, oc,
                           lurl[0] ? lurl : "?");
                    npr++;
                }
                printf("[SCAN] has_pragma=1 候选共 %d 个\n", npr);
            }
            return 0;
        }

        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();
        /* 供 segv_handler 的 ReversePc 解析使用 */
        {   Dart_Isolate iso = FN(S_CUR_ISO, Dart_CurrentIsolate_fn)();
            if (iso) g_rpc_group = untag(*(uintptr_t*)(untag((uintptr_t)iso) + 0x38));
            g_rpc_nul = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        }
        Dart_Handle lh = FN(S_NEWSTR, Dart_NewStr_fn)(libname);
        Dart_Handle lib = FN(S_LOOKUP_LIB, Dart_LookupLibrary_fn)(lh);
        int heap_lib = 0;
        /* FAEE_HEAPLIB=1: 强制走"堆里的 Library"路径（对照实验用） */
        int force_heap = getenv("FAEE_HEAPLIB") ? 1 : 0;
        if (force_heap) printf("[E6] 强制堆库路径 (FAEE_HEAPLIB)\n");
        if (force_heap || FN(S_IS_ERROR, Dart_IsError_fn)(lib)) {
            /* AOT 把 App 子库合并掉了: LookupLibrary 查不到，但 Library 对象仍在堆里。
             * 扫堆找 name==fnname 的 Function，沿 owner(Class).library 取其 Library，
             * 校验 url 后直接用该 ObjectPtr 当 handle（本 VM 的 Dart_Handle 即裸 ObjectPtr）。 */
            if (!force_heap)
                printf("[E6] 查库失败 %s: %s\n", libname, FN(S_GET_ERROR, Dart_GetError_fn)(lib));
            g_nregs = 0; parse_maps();
            uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
            uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
            uint32_t lc32 = 0; int n_cand = 0, n_segv = 0;
            printf("[E6] 扫堆找 Library %s ...\n", libname);
            for (int r = 0; r < g_nregs; r++) {
                uintptr_t st = g_regs[r].start, en = g_regs[r].end;
                if (hb && (st < hb || st >= hb + 0x100000000ULL)) continue;
                if (en - st > 512u * 1024 * 1024) continue;
                g_scan_active = 1;
                if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; n_segv++; continue; }
                for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en; p += 4) {
                    uint32_t v = *(uint32_t*)p;
                    if (!(v & 1)) continue;
                    uintptr_t ob = (hb | (uintptr_t)v) - 1;
                    if (ob + 1 == nul0 || !is_readable(ob) || !is_readable(ob + 0x40)) continue;
                    if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 7) continue;      /* Function */
                    char nm[128];
                    if (e6_read_string(hb, nul0, *(uint32_t*)(ob + 0x18), nm, sizeof(nm)) < 0) continue;
                    if (strcmp(nm, fnname) != 0) continue;
                    uint32_t oc = *(uint32_t*)(ob + 0x1c);
                    if (!(oc & 1)) continue;
                    uintptr_t ou = (hb | (uintptr_t)oc) - 1;
                    if (!is_readable(ou) || !is_readable(ou + 0x40)) continue;
                    if (((*(uint32_t*)ou >> 12) & 0xFFFFF) != 5) continue;      /* Class */
                    uint32_t lc = *(uint32_t*)(ou + 0x24);                     /* Class.library */
                    if (!(lc & 1) || !is_readable((hb | (uintptr_t)lc) - 1)) continue;
                    uintptr_t lu2 = (hb | (uintptr_t)lc) - 1;
                    char lurl[160];
                    e6_read_string(hb, nul0, *(uint32_t*)(lu2 + 0xc), lurl, sizeof(lurl));
                    n_cand++;
                    if (lc32 == 0 && strcmp(lurl, libname) == 0) lc32 = lc;
                    if (n_cand <= 20) printf("[E6] 候选 %s owner=%08x lib=%s\n", nm, oc, lurl);
                }
                g_scan_active = 0;
            }
            printf("[E6] 候选 %d 个 (region SEGV 跳过 %d)\n", n_cand, n_segv);
            if (!lc32) {
                printf("[E6-FAIL] 堆里没有属于 %s 的函数 %s\n", libname, fnname);
                FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
            }
            static uintptr_t heap_lib_ptr;
            heap_lib_ptr = hb | (uintptr_t)lc32;
            lib = (Dart_Handle)&heap_lib_ptr;
            heap_lib = 1;
            printf("[E6] 使用堆里的 Library ObjectPtr=0x%llx\n", (unsigned long long)heap_lib_ptr);
        }
        /* 刷新 maps（堆是启动后分配的，启动时的快照已过期） */
        g_nregs = 0; parse_maps();
        uintptr_t nul = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t base = nul & 0xFFFFFFFF00000000ULL;
        uintptr_t libp = *(uintptr_t*)lib;
        uint32_t libc32 = (uint32_t)(libp & 0xFFFFFFFFu);
        uintptr_t lu = libp - 1;
        uint32_t dc = *(uint32_t*)(lu + 0x14);
        uintptr_t du = (base | (uintptr_t)dc) - 1;
        int32_t dlen = (int32_t)(*(uint32_t*)(du + 0xc)) >> 1;
        int32_t dict_size = dlen - 1;
        printf("[E6] heap_base=0x%llx lib=0x%llx dict=0x%llx dict_size=%d\n",
               (unsigned long long)base, (unsigned long long)libp,
               (unsigned long long)du, dict_size);
        if (dict_size <= 0 || dict_size > 65536) {
            printf("[E6-FAIL] 字典尺寸异常 len=%d\n", dlen);
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        /* 读取现有条目（正确 Function 偏移: entry_point@+8 name@+0x18 owner@+0x1c） */
        uint32_t fn_c = 0;   /* 目标 Function 的压缩指针 */
        for (int32_t i = 0; i < dict_size; i++) {
            uint32_t e = *(uint32_t*)(du + 0x10 + 4 * i);
            if (!(e & 1) || (base | (uintptr_t)e) == nul) { printf("[E6] dict[%d] 空\n", i); continue; }
            uintptr_t ob = (base | (uintptr_t)e) - 1;
            uint32_t cid = (*(uint32_t*)ob >> 12) & 0xFFFFF;
            uint32_t owner = *(uint32_t*)(ob + 0x1c);
            char nm[128];
            int rl = e6_read_string(base, nul, *(uint32_t*)(ob + 0x18), nm, sizeof(nm));
            printf("[E6] dict[%d] cid=%u owner=%08x name=%s entry=0x%llx\n", i, cid,
                   owner, rl >= 0 ? nm : "(不可读)",
                   (unsigned long long)(cid == 7 ? *(uintptr_t*)(ob + 8) : 0));
            if (cid == 7 && rl >= 0 && strcmp(nm, fnname) == 0) fn_c = e;
        }

        if (!fn_c) {
            /* 字典里没有 -> 扫堆: cid=7 且 owner==lib 或 owner==toplevel_class */
            uint32_t topcls32 = *(uint32_t*)(lu + 0x1c);   /* toplevel_class */
            uintptr_t fn_found = 0;
            int n_top = 0, n_segv = 0;
            printf("[E6] 字典无 %s，扫堆找 owner∈{%08x,%08x} 的 Function...\n", fnname, libc32, topcls32);
            for (int r = 0; r < g_nregs; r++) {
                uintptr_t st = g_regs[r].start, en = g_regs[r].end;
                if (st < base || st >= base + 0x100000000ULL) continue;
                if (en - st > 512u * 1024 * 1024) continue;
                g_scan_active = 1;
                if (sigsetjmp(g_scan_jmp, 1) != 0) { g_scan_active = 0; n_segv++; continue; }
                for (uintptr_t p = (st + 3) & ~(uintptr_t)3; p + 4 <= en; p += 4) {
                    uint32_t v = *(uint32_t*)p;
                    if (!(v & 1)) continue;
                    uintptr_t full = base | (uintptr_t)v;
                    if (full == nul) continue;
                    uintptr_t ob = full - 1;
                    if (!is_readable(ob) || !is_readable(ob + 0x40)) continue;
                    uint32_t tags = *(uint32_t*)ob;
                    if (((tags >> 12) & 0xFFFFF) != 7) continue;      /* Function */
                    uint32_t owner = *(uint32_t*)(ob + 0x1c);
                    if (owner != libc32 && owner != topcls32) continue;
                    char nm[128];
                    int rl = e6_read_string(base, nul, *(uint32_t*)(ob + 0x18), nm, sizeof(nm));
                    if (n_top < 40) {
                        printf("[E6] top-level Function \"%s\" entry=0x%llx owner=%08x\n",
                               rl >= 0 ? nm : "?",
                               (unsigned long long)*(uintptr_t*)(ob + 8), owner);
                    }
                    n_top++;
                    if (rl >= 0 && strcmp(nm, fnname) == 0 && fn_found == 0) fn_found = full;
                }
                g_scan_active = 0;
            }
            printf("[E6] 顶层 Function 共 %d 个 (region SEGV 跳过 %d)\n", n_top, n_segv);
            if (!fn_found) {
                printf("[E6-FAIL] 未找到顶层函数 \"%s\"\n", fnname);
                FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
            }
            fn_c = (uint32_t)(fn_found & 0xFFFFFFFFu);
        }
        printf("[E6] 目标 %s Function 压缩指针 = %08x\n", fnname, fn_c);
        /* 入口机器码 dump（离线反汇编用：确认参数寄存器约定） */
        {   uintptr_t feu = (base | (uintptr_t)fn_c) - 1;
            uintptr_t ep = *(uintptr_t*)(feu + 8);
            uintptr_t uep = *(uintptr_t*)(feu + 0x10);
            printf("[E6] entry=0x%llx unchecked_entry=0x%llx\n",
                   (unsigned long long)ep, (unsigned long long)uep);
            print_module_base("libapp.so");
            print_module_base("libflutter.so");
            printf("[E6] entry=0x%llx code:\n", (unsigned long long)ep);
            dump_mem("[E6] entry_code", ep, 0x60);
        }
        /* kind_tag_@+0x30 (预编译运行时布局: +8 entry, +0x10 unchecked_entry, +0x18 name,
         * +0x1c owner, +0x20 sig, +0x24 data, +0x28 ic_data, +0x2c code, +0x30 kind_tag) */
        /* has_pragma: VerifyEntryPointHelper 在预编译运行时只看 has_pragma() && HasCode()。 */
        uint32_t* ktagp = (uint32_t*)((base | (uintptr_t)fn_c) - 1 + 0x30);
        uint32_t ktag = *ktagp;
        printf("[E6] kind_tag = %08x\n", ktag);
        {   uintptr_t fu = (base | (uintptr_t)fn_c) - 1;
            printf("[E6] raw:"); for (int o = 0x28; o < 0x48; o += 4) printf(" +%x=%08x", o, *(uint32_t*)(fu + o)); printf("\n"); }
        uint32_t code_c = *(uint32_t*)((base | (uintptr_t)fn_c) - 1 + 0x2c);
        /* has_pragma = bit 26: 反汇编 libflutter!VerifyEntryPoint(0x935758) `ldur w9,[x8,#0x2f]; tbz w9,#0x1a,fail`
         * (Kind 5 位 + Recognized 10 位 + Async 2 位 + 9 个单比特) */
        if (!(ktag & (1u << 26))) {
            if (getenv("FAEE_NOPRAGMA")) {
                printf("[E6] has_pragma=0 -> 不伪造该位（诚实模式，交由 VM VerifyEntryPoint 判定）\n");
            } else {
                printf("[E6] has_pragma=0 code=%08x -> 置 bit26\n", code_c);
                *ktagp = ktag | (1u << 26);
            }
        }
        /* ---- Code 对象的 4 个入口点: entry / monomorphic / unchecked / monomorphic_unchecked
         *   AOT 里 checked entry (反射用, 参数压栈) 与 direct entry (直接调用, 参数在寄存器) 不同。
         *   若 Function::entry_point_ 指向的是 direct entry，则反射调用会取不到参数。 */
        if (code_c & 1) {
            uintptr_t cou = (base | (uintptr_t)code_c) - 1;
            uintptr_t ce   = *(uintptr_t*)(cou + 0x08);
            uintptr_t cme  = *(uintptr_t*)(cou + 0x10);
            uintptr_t cue  = *(uintptr_t*)(cou + 0x18);
            uintptr_t cmue = *(uintptr_t*)(cou + 0x20);
            uintptr_t fe   = *(uintptr_t*)((base | (uintptr_t)fn_c) - 1 + 0x08);
            printf("[E6] Code entry=0x%lx mono=0x%lx unchecked=0x%lx monounck=0x%lx | Function.entry=0x%lx\n",
                   (unsigned long)ce, (unsigned long)cme, (unsigned long)cue,
                   (unsigned long)cmue, (unsigned long)fe);
            if (ce && ce != fe) {
                printf("[E6] >>> Function.entry_point_ 指向 direct entry，改指向 Code.entry_point_ (checked entry)\n");
                *(uintptr_t*)((base | (uintptr_t)fn_c) - 1 + 0x08) = ce;
            }
        }

        /* 写回字典: 把目标 Function 填入所有空槽。
         * LookupEntry 从 hash%dict_size 开始线性探测，任一探测起点遇到含目标
         * 的槽都会命中（探测仅在 null 处停止，填满后不存在 null 停止点）。
         * 仅对小字典执行（dict_size<=4），避免破坏 dart: 系库的大表。 */
        if (dict_size <= 4 || heap_lib) {
            int filled = 0;
            for (int32_t i = 0; i < dict_size; i++) {
                uint32_t e = *(uint32_t*)(du + 0x10 + 4 * i);
                bool is_null = !(e & 1) || (base | (uintptr_t)e) == nul;
                if (is_null || e == fn_c) {
                    *(uint32_t*)(du + 0x10 + 4 * i) = fn_c;
                    filled++;
                }
            }
            printf("[E6] 已将 %s 填入 %d 个槽位\n", fnname, filled);
            if (!filled) {
                printf("[E6-FAIL] 字典无空槽，无法注入 %s\n", fnname);
                FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
            }
        } else {
            printf("[E6] 大字典(dict_size=%d)暂不填写，直接 Invoke 验证\n", dict_size);
        }

        int32_t donor_nfix = -1;

        /* ---- 优先使用目标 Function 自身的真实签名（E8 约束：不为通过校验而伪造函数元数据）---- */
        int32_t own_nfix = -1, own_sigcid = -1; uint32_t own_sig = 0;
        {
            uint32_t sc = *(uint32_t*)((base | (uintptr_t)fn_c) - 1 + 0x20);
            own_sig = sc;
            own_sigcid = faee_cid(base, sc);
            if (own_sigcid == FAEE_CID_FUNCTIONTYPE) {
                uintptr_t su = (base | (uintptr_t)sc) - 1;
                own_nfix = (int)((*(uint32_t*)(su + 0x30) >> 2) & 0x3FFF);
            } else if (own_sigcid == FAEE_CID_WSR) {
                /* WSR: target@+0x08, replacement@+0x0c；两个都看，取真正是 FunctionType 的那个 */
                uintptr_t su = (base | (uintptr_t)sc) - 1;
                uint32_t t = *(uint32_t*)(su + 0x08), r = *(uint32_t*)(su + 0x0c);
                int tc = faee_cid(base, t), rc = faee_cid(base, r);
                printf("[E6]   WSR target@+8 cid=%d replacement@+c cid=%d\n", tc, rc);
                if (tc == FAEE_CID_FUNCTIONTYPE) {
                    own_sig = t; own_sigcid = tc;
                    own_nfix = (int)((*(uint32_t*)((base | (uintptr_t)t) - 1 + 0x30) >> 2) & 0x3FFF);
                } else if (rc == FAEE_CID_FUNCTIONTYPE) {
                    own_sig = r; own_sigcid = rc;
                    own_nfix = (int)((*(uint32_t*)((base | (uintptr_t)r) - 1 + 0x30) >> 2) & 0x3FFF);
                }
            }
            printf("[E6] 目标自身签名 sig=%08x cid=%d (%s) num_fixed=%d\n",
                   own_sig, own_sigcid,
                   own_sigcid == FAEE_CID_FUNCTIONTYPE ? "FunctionType" :
                   own_sigcid == FAEE_CID_NULL ? "Null->签名已被AOT剪枝" :
                   own_sigcid == FAEE_CID_WSR ? "WSR(无法解包)" : "未知", own_nfix);
        }
        if (own_sigcid == 50 && own_nfix >= 0) {
            donor_nfix = own_nfix;
            printf("[E6] 使用目标自身真实签名（不移植、不伪造元数据）\n");
        } else {
        /* ---- 签名移植（仅在目标签名被 AOT 剪枝为 null 时启用）----
         *     AOT precompiler 把非保留函数的 signature 换成 WSR(null_function_type),
         *     反序列化后 = null -> DoArgumentTypesMatch 直接返回 EntryPointFunctionInvocationError。
         *     借用 dart:core 中一个有完好签名的函数（donorname，默认 identityHashCode）。
         *     参数个数 = 捐赠者的 num_fixed，由 argv[6]/argv[7] 提供 String 实参。 */
        {
            Dart_Handle ch = FN(S_NEWSTR, Dart_NewStr_fn)("dart:core");
            Dart_Handle core = FN(S_LOOKUP_LIB, Dart_LookupLibrary_fn)(ch);
            if (!FN(S_IS_ERROR, Dart_IsError_fn)(core)) {
                uintptr_t corep = *(uintptr_t*)core;
                uint32_t cdc = *(uint32_t*)(corep - 1 + 0x14);
                uintptr_t cdu = (base | (uintptr_t)cdc) - 1;
                int32_t cdlen = (int32_t)(*(uint32_t*)(cdu + 0xc)) >> 1;
                uint32_t donor_fn = 0;
                for (int32_t i = 0; i < cdlen - 1; i++) {
                    uint32_t e = *(uint32_t*)(cdu + 0x10 + 4 * i);
                    if (!(e & 1) || (base | (uintptr_t)e) == nul) continue;
                    uintptr_t ob = (base | (uintptr_t)e) - 1;
                    if (((*(uint32_t*)ob >> 12) & 0xFFFFF) != 7) continue;
                    char nm[64];
                    if (e6_read_string(base, nul, *(uint32_t*)(ob + 0x18), nm, sizeof(nm)) >= 0 &&
                        strcmp(nm, donorname) == 0) { donor_fn = e; break; }
                }
                if (donor_fn) {
                    uint32_t dsig = *(uint32_t*)((base | (uintptr_t)donor_fn) - 1 + 0x20);
                    uintptr_t dsig_u = (base | (uintptr_t)dsig) - 1;
                    uint32_t dsig_cid = (*(uint32_t*)dsig_u >> 12) & 0xFFFFF;
                    if (dsig_cid == 16) {
                        uint32_t inner = *(uint32_t*)(dsig_u + 0xc);
                        dsig_u = (base | (uintptr_t)inner) - 1;
                        dsig = inner;
                        dsig_cid = (*(uint32_t*)dsig_u >> 12) & 0xFFFFF;
                    }
                    donor_nfix = -1;
                    if (dsig_cid == 50) {
                        uint32_t packed = *(uint32_t*)(dsig_u + 0x30);
                        donor_nfix = (packed >> 2) & 0x3FFF;
                    }
                    printf("[E6] 捐赠签名 %s.sig=%08x cid=%u num_fixed=%d\n",
                           donorname, dsig, dsig_cid, donor_nfix);
                    if (dsig_cid == 50 && donor_nfix >= 0 && donor_nfix <= 2) {
                        *(uint32_t*)((base | (uintptr_t)fn_c) - 1 + 0x20) = dsig;
                        printf("[E6] 已移植签名到 %s Function\n", fnname);
                    } else {
                        printf("[E6] 捐赠签名不可用，跳过移植\n");
                    }
                } else printf("[E6] dart:core 字典未找到捐赠者 %s\n", donorname);
            }
        }
        }   /* end else: 签名被剪枝才移植 */

        /* 回读验证写入持久性 */
        printf("[E6] 回读: dict[0]=%08x dict[1]=%08x\n",
               *(uint32_t*)(du + 0x10), *(uint32_t*)(du + 0x14));

        /* ---- 实参诊断: 确认传给 Dart_Invoke 的 handle 本身不是 null ---- */
        #define DIAG_ARG(tag, h) do { \
            Dart_Handle _h = (h); \
            if (FN(S_IS_ERROR, Dart_IsError_fn)(_h)) { \
                printf("[E6] %s ERROR: %s\n", (tag), FN(S_GET_ERROR, Dart_GetError_fn)(_h)); \
            } else { \
                printf("[E6] %s null=%d raw=%p", (tag), \
                       (int)FN(S_IS_NULL, Dart_IsX_fn)(_h), (void*)_h); \
                Dart_Handle _t = FN(S_TOSTR, Dart_ToString_fn)(_h); \
                if (!FN(S_IS_ERROR, Dart_IsError_fn)(_t)) { \
                    const char* _cs = NULL; \
                    FN(S_STR_TO_CSTR, Dart_StrToC_fn)(_t, &_cs); \
                    printf(" toString=\"%s\"", _cs ? _cs : "?"); \
                } \
                printf("\n"); \
            } \
        } while (0)

        /* Dart_Invoke: 参数个数由捐赠者 num_fixed 决定；String 实参从 argv[6]/argv[7] */
        Dart_Handle fn_h = FN(S_NEWSTR, Dart_NewStr_fn)(fnname);
        Dart_Handle res;
        int nargs = (donor_nfix >= 0 && donor_nfix <= 2) ? donor_nfix : 1;
        const char* s1 = (argc > 6) ? argv[6] : "";
        const char* s2 = (argc > 7) ? argv[7] : "";
        /* 实参构造: "i:123" -> Dart_NewInteger，否则 String */
        #define MKARG(sv) ((strncmp(sv, "i:", 2) == 0) \
                            ? FN(S_NEWINT, Dart_NewInt_fn)(strtoll((sv) + 2, NULL, 10)) \
                            : FN(S_NEWSTR, Dart_NewStr_fn)(sv))
        if (nargs == 0) {
            printf("[E6] Dart_Invoke(%s, %s, 0 args) ...\n", libname, fnname); fflush(stdout);
            res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_h, 0, NULL);
        } else if (nargs == 1) {
            /* 默认: 1 个空 List（兼容 main）；否则按 argv[6] 构造 */
            Dart_Handle a = (argc > 6 && strcmp(fnname, "main") != 0)
                            ? MKARG(s1)
                            : FN(S_NEW_LIST, Dart_NewList_fn)(0);
            Dart_Handle args[1] = { a };
            DIAG_ARG("arg0", a);
            printf("[E6] Dart_Invoke(%s, %s, 1 arg) ...\n", libname, fnname); fflush(stdout);
            res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_h, 1, args);
        } else {
            Dart_Handle a1 = MKARG(s1);
            Dart_Handle a2 = MKARG(s2);
            Dart_Handle args[2] = { a1, a2 };
            DIAG_ARG("arg0", a1);
            DIAG_ARG("arg1", a2);
            printf("[E6] Dart_Invoke(%s, %s, 2 args: \"%s\",\"%s\") ...\n",
                   libname, fnname, s1, s2); fflush(stdout);
            res = FN(S_INVOKE, Dart_Invoke_fn)(lib, fn_h, 2, args);
        }
        printf("[E6] Invoke returned\n"); fflush(stdout);
        if (FN(S_IS_ERROR, Dart_IsError_fn)(res)) {
            printf("[E6-FAIL] %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(res));
        } else {
            dump_handle("E6 result", res);
            printf("\n[E6-PASS] ===== 顶层函数 %s() 执行链打通 =====\n", fnname);

            /* ---- E7: 解剖返回的 Future 状态（验证边界）---- */
            printf("\n[E7] ===== Future 状态诊断 =====\n");
            Dart_Handle ts = FN(S_TOSTR, Dart_ToString_fn)(res);
            if (FN(S_IS_ERROR, Dart_IsError_fn)(ts)) {
                printf("[E7] ToString ERROR: %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(ts));
            } else if (FN(S_IS_STRING, Dart_IsX_fn)(ts)) {
                const char* cs = NULL;
                FN(S_STR_TO_CSTR, Dart_StrToC_fn)(ts, &cs);
                printf("[E7] ToString = \"%s\"\n", cs ? cs : "?");
            }
            /* _Future._state (Dart 3.11.5 future_impl.dart):
             *   0=_stateIncomplete  1=_stateIgnoreError  2=_statePendingComplete
             *   4=_stateChained     8=_stateValue(完成有值)  16=_stateError(完成有错) */
            Dart_Handle st_name = FN(S_NEWSTR, Dart_NewStr_fn)("_state");
            Dart_Handle st = FN(S_GET_FIELD, Dart_GetField_fn)(res, st_name);
            if (FN(S_IS_ERROR, Dart_IsError_fn)(st)) {
                printf("[E7] _state 读取失败: %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(st));
            } else if (FN(S_IS_INTEGER, Dart_IsX_fn)(st)) {
                int64_t sv = 0;
                FN(S_INT_TO_I64, Dart_IntToI64_fn)(st, &sv);
                int complete = (sv & (8 | 16)) != 0;
                int has_error = (sv & 16) != 0;
                printf("[E7] _state = %lld  (completed=%d hasError=%d :: %s)\n",
                       (long long)sv, complete, has_error,
                       (sv & 16) ? "_stateError" : (sv & 8) ? "_stateValue(成功完成)" :
                       (sv & 4) ? "_stateChained" : (sv & 2) ? "_statePendingComplete" :
                       (sv & 1) ? "_stateIgnoreError" : "_stateIncomplete(未完成)");
            } else {
                printf("[E7] _state = <非整数: %s>\n",
                       FN(S_IS_NULL, Dart_IsX_fn)(st) ? "null" : "其它对象");
            }
            /* _Future._resultOrListeners: null = 无结果无监听器 */
            Dart_Handle rl_name = FN(S_NEWSTR, Dart_NewStr_fn)("_resultOrListeners");
            Dart_Handle rl = FN(S_GET_FIELD, Dart_GetField_fn)(res, rl_name);
            if (FN(S_IS_ERROR, Dart_IsError_fn)(rl)) {
                printf("[E7] _resultOrListeners 读取失败: %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(rl));
            } else {
                printf("[E7] _resultOrListeners = %s\n",
                       FN(S_IS_NULL, Dart_IsX_fn)(rl) ? "null" : "<非null>");
            }
            printf("[E7] 注: host 无 event loop(message notify 回调全 NULL)，"
                   "async 函数在首个 await 处挂起属预期\n");
        }
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

    /* ---- e4f: GetField + InvokeClosure（引擎同款路径）---- */
    if(strcmp(stage,"e4f")==0 && argc>4){
        FN(S_ENTER_SCOPE,Dart_EnterScope_fn)();
        const char* libname=(argc>3)?argv[3]:"package:localsend_app/main.dart";
        const char* fnname=argv[4];
        Dart_Handle u=FN(S_NEWSTR,Dart_NewStr_fn)(libname);
        Dart_Handle lib=FN(S_LOOKUP_LIB,Dart_LookupLibrary_fn)(u);
        if(FN(S_IS_ERROR,Dart_IsError_fn)(lib)){
            printf("[E4F-FAIL] lib %s\n",FN(S_GET_ERROR,Dart_GetError_fn)(lib));
            FN(S_EXIT_SCOPE,Dart_ExitScope_fn)(); return 1;
        }
        Dart_Handle nm=FN(S_NEWSTR,Dart_NewStr_fn)(fnname);
        Dart_Handle fn=FN(S_GET_FIELD,Dart_GetField_fn)(lib,nm);
        if(FN(S_IS_ERROR,Dart_IsError_fn)(fn)){
            printf("[E4F-FAIL] GetField %s: %s\n",fnname,
                   FN(S_GET_ERROR,Dart_GetError_fn)(fn));
            FN(S_EXIT_SCOPE,Dart_ExitScope_fn)(); return 1;
        }
        if(FN(S_IS_NULL,Dart_IsNull_ft)(fn)){
            printf("[E4F] GetField %s = null（名字未保留？）\n",fnname);
            FN(S_EXIT_SCOPE,Dart_ExitScope_fn)(); return 1;
        }
        printf("[E4F] GetField %s -> function handle OK\n",fnname);
        Dart_Handle a,b;
        if(argc>5 && strncmp(argv[5],"s:",2)==0) a=FN(S_NEWSTR,Dart_NewStr_fn)(argv[5]+2);
        else a=FN(S_NEWINT,Dart_NewInt_fn)((argc>5)?strtoll(argv[5],NULL,10):7);
        if(argc>6 && strncmp(argv[6],"s:",2)==0) b=FN(S_NEWSTR,Dart_NewStr_fn)(argv[6]+2);
        else b=FN(S_NEWINT,Dart_NewInt_fn)((argc>6)?strtoll(argv[6],NULL,10):7);
        Dart_Handle args[2]={a,b};
        int n=(argc>6)?2:1;
        printf("[E4F] InvokeClosure argc=%d ...\n",n); fflush(stdout);
        Dart_Handle res=FN(S_INVOKE_CLOSURE,Dart_InvokeClosure_fn)(fn,n,args);
        printf("[E4F] InvokeClosure returned\n"); fflush(stdout);
        if(FN(S_IS_ERROR,Dart_IsError_fn)(res))
            printf("[E4F-FAIL] %s\n",FN(S_GET_ERROR,Dart_GetError_fn)(res));
        else { dump_handle("E4F result",res); printf("[E4F-OK] %s 执行完成\n",fnname); }
        FN(S_EXIT_SCOPE,Dart_ExitScope_fn)();
        return 0;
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
