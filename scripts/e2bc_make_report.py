"""E2-B / E2-C 静态核查最终报告生成器。

输入：extract/e2b_elf_layout.json（样本 ELF 实证）
输出：extract/e2bc_report.json
只做报告汇总，不加载、不执行、不修改 APK。
"""
from __future__ import annotations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXTRACT = ROOT / "extract"
OUT = EXTRACT / "e2bc_report.json"

layout = json.loads((EXTRACT / "e2b_elf_layout.json").read_text(encoding="utf-8"))

report = {
    "experiment": "E2-B / E2-C 静态源码与 ELF 核查",
    "date": "2026-12-01",
    "scope": "静态核查；未编写宿主程序、未修改 APK、未执行 VM 初始化、未开始 E3 运行",
    "version_lock": {
        "flutter": "3.41.9",
        "engine_revision": "42d3d75a56efe1a2e9902f52dc8006099c45d937",
        "dart": "3.11.5",
        "snapshot_hash": "78da37fed6bf1489361a312568249f3f",
        "source_refs": [
            "host/ref/elf_loader_3.11.5.cc (runtime/bin/elf_loader.cc)",
            "host/ref/vm_dart.cc (runtime/vm/dart.cc)",
            "host/ref/vm_dart_api_impl.cc (runtime/vm/dart_api_impl.cc)",
            "host/ref/app_snapshot_3.11.5.cc (runtime/vm/app_snapshot.cc)",
            "host/ref/vm_image_snapshot.cc / .h",
            "host/ref/vm_bss_relocs.cc (runtime/vm/bss_relocs.cc)",
            "host/ref/elf_3.11.5.cc (runtime/vm/elf.cc, gen_snapshot 侧)",
            "host/ref/dart_vm.cc / dart_isolate.cc / dart_snapshot.cc (Flutter Engine)",
        ],
    },

    "e2b_answers": [
        {
            "id": "Q1",
            "question": "Snapshot Instructions 是否允许直接使用 ELF 中已有的代码映射？",
            "answer": "允许。VM 对 vm_snapshot_instructions / snapshot_instructions 指针只做非空、对齐、版本与 features 校验，不要求来自 Dart_LoadELF。Flutter Engine 自身就是把已映射的地址直接传入。",
            "level": "源码证实",
            "evidence": [
                "vm_dart.cc:449-476  Dart::Init: Snapshot::SetupFromBuffer(vm_snapshot_data); 若 IncludesCode 且 instructions==nullptr 报 'Missing instructions snapshot'; 然后 FullSnapshotReader reader(snapshot, vm_snapshot_instructions, T)",
                "vm_dart_api_impl.cc:1328-1347  Dart_CreateIsolateGroup 把 snapshot_data / snapshot_instructions 存入 IsolateGroupSource",
                "dart_snapshot.cc:239-247  GetDataMapping()/GetInstructionsMapping() 返回 fml::Mapping::GetMapping()",
                "dart_vm.cc:441-445  params.vm_snapshot_data / vm_snapshot_instructions = mapping->GetMapping()",
                "dart_isolate.cc:1133-1140  Dart_CreateIsolateGroup 传入 isolate snapshot 的两个 mapping 指针",
            ],
        },
        {
            "id": "Q2",
            "question": "Snapshot 内部的代码引用是否依赖原始加载地址？",
            "answer": "不依赖。代码/对象引用都是相对各自 image 基址的偏移；Dart_LoadELF 把整个 ELF 重映射到 VirtualMemory::Allocate 返回的任意基址；样本 libapp.so 无动态重定位节。仅要求基址满足 kObjectStartAlignment 且段间相对布局不变。",
            "level": "源码证实 + ELF证实",
            "evidence": [
                "vm_image_snapshot.cc:2107-2109  GetBareInstructionsAt(offset) = instructions_image_ + offset",
                "vm_image_snapshot.cc:2130-2137  GetObjectAt(offset) = data_image_ + offset",
                "elf_loader_3.11.5.cc:268-289  base_ = VirtualMemory::Allocate(total_memory); memory_start = base_->address() + memory_offset - adjustment（任意基址 + 固定相对偏移）",
                "elf_loader_3.11.5.cc:390  ResolveSymbols: *output = base_->start() + sym.value",
                "样本 ELF: dynamic_relocation_sections = []（无 .rela.dyn / .relr.dyn）",
            ],
        },
        {
            "id": "Q3",
            "question": "是否存在重定位、地址修正或写入代码页的过程？",
            "answer": "有运行时写入，但目标是 RW 的 BSS 段，不写 RX 代码页。ReadProgramSnapshot() 之后调用 InitializeBSS() → BSS::Initialize()，向 BSS 槽写入 DLRT_GetFfiCallbackMetadata / DLRT_ExitTemporaryIsolate / DLRT_ExitIsolateGroupBoundIsolate 三个运行时地址。代码页保持只读。",
            "level": "源码证实 + ELF证实",
            "evidence": [
                "app_snapshot_3.11.5.cc:10008-10059  ReadProgramSnapshot: VerifyVersionAndFeatures → VerifyImageAlignment → SetupImagePage(data,false)/SetupImagePage(instr,true) → Deserialize → InitializeBSS()",
                "app_snapshot_3.11.5.cc:10108-10117  InitializeBSS(): Image image(instructions_image_); if (auto bss = image.bss()) BSS::Initialize(thread_, bss, vm=false)",
                "vm_image_snapshot.cc:69-79  Image::bss() = raw_memory_ + extra_info_->bss_offset_；注释「translating from the start of the instructions (read-only) to the start of the BSS (read-write)」",
                "vm_bss_relocs.cc:12-40  BSS::Initialize 用 compare_exchange_strong 写 3 个 DLRT_* 地址",
                "elf_3.11.5.cc:1417  PT_LOAD 段顺序 RO / RX (.text) / RW (.dynamic and .bss)",
                "样本 ELF: .bss size=48, flags=0x3 (WRITE|ALLOC), 位于 RW PT_LOAD",
            ],
        },
        {
            "id": "Q4",
            "question": "如果使用独立映射，VM 是否支持这种映射方式？",
            "answer": "支持「整个 ELF 连续重映射到任意对齐基址」（Dart_LoadELF 就是这么做的）；不支持「把四份 .bin 各自独立映射」——Image::bss() 依赖 instructions 与 BSS 的固定偏移，且 Dart_LoadELF 要求 ET_DYN + .dynsym/.dynstr + PT_LOAD flags 仅 R/RW/RX。另外 compressed-pointers 下 Data 不能当堆页直接 mmap。",
            "level": "源码证实 + 合理推断",
            "evidence": [
                "elf_loader_3.11.5.cc:183-184  只允许 ET_DYN；:263-264 alignment 必须是 2 的幂；:292-301 只接受 PF_R / PF_R|PF_W / PF_R|PF_X，其他报 'Unsupported segment flag set.'",
                "elf_loader_3.11.5.cc:344-362  必须存在 .dynstr 与 .dynsym；:379-390  通过 .dynsym 找四个 _kDart*Snapshot* 符号",
                "elf_loader_3.11.5.cc:141  elf_data_offset 必须页对齐；:281-283  (memory_offset % PageSize) == (file_offset % PageSize)",
                "app_snapshot_3.11.5.cc:7875-7889  RODataSerializationCluster 的直接 mmap 优化被 #if !defined(DART_COMPRESSED_POINTERS) 包裹；样本含 compressed-pointers → 不启用",
                "路线 A 限制：Dart_LoadELF / Dart_UnloadELF 在 libflutter.so 符号表 0 命中（属 runtime/bin standalone embedder），不可直接调用",
            ],
        },
        {
            "id": "Q5",
            "question": "VM 对 Instructions 地址、Data 地址分别有什么约束？",
            "answer": "共同：非空、kObjectStartAlignment 对齐、生命周期覆盖 VM/Isolate 全程。Instructions：R-X 且与 BSS 保持 image header 内的固定相对偏移（BSS 必须 RW 可写）。Data：R--，且必须能通过 SnapshotHeaderReader::VerifyVersionAndFeatures()（snapshot hash + features，含 compressed-pointers）严格校验。",
            "level": "源码证实",
            "evidence": [
                "vm_image_snapshot.cc:2096-2103  ImageReader::VerifyAlignment(): 两个 image 均须 Utils::IsAligned(..., kObjectStartAlignment)，否则 'Snapshot is misaligned'",
                "app_snapshot_3.11.5.cc:9324-9335  VerifyVersionAndFeatures → VerifyVersion + VerifyFeatures",
                "vm_dart.cc:456-464  IncludesCode 时 instructions 必须非空",
                "样本 ELF: 3 个 PT_LOAD = R--(vaddr 0) / R-X / RW-，align=0x10000；四个快照符号 st_value = 0x340 / 0x6a0000 / 0x4b40 / 0x6b6a40，分别在 R-- 与 R-X 段",
            ],
        },
    ],

    "e2b_elf_evidence": {
        "elf_type": layout["elf"]["type"],
        "elf_machine": layout["elf"]["machine"],
        "pt_load": layout["pt_load"],
        "symbol_tables": layout["symbol_tables"],
        "snapshot_symbols": layout["snapshot_symbols"],
        "dynamic_relocation_sections": layout["dynamic_relocation_sections"],
        "bss_section": {"name": ".bss", "addr": "0xe20060", "size": 48,
                         "flags": "0x3 (SHF_WRITE|SHF_ALLOC)", "in": "RW PT_LOAD"},
        "note": "p_vaddr == p_offset，首段 vaddr=0 → load_bias = dlpi_addr = 映射基址；符号运行时地址 = load_bias + st_value，不是 dlopen 句柄 + st_value",
    },

    "e2b_key_findings": [
        {"level": "ELF证实", "text": "Dart_LoadELF / Dart_UnloadELF / Dart_LoadELF_Memory 未编入 libflutter.so（符号包 .symtab 中 LoadELF/UnloadELF/Snapshot/ELF 命中数均为 0），路线 A 必须自行建立映射"},
        {"level": "源码证实", "text": "Flutter Engine 走 dart_snapshot.cc 的 SearchMapping：embedder_mapping_callback → FileMapping::CreateReadExecute/CreateReadOnly → NativeLibrary(dlopen)+SymbolMapping(dlsym) → 当前进程 dlsym；四个符号名常量为 kDartVmSnapshotData 等（样本 .dynsym 实际名为带下划线前缀 _kDart*）"},
        {"level": "合理推断", "text": "最简宿主路径：dlopen(libapp.so) 由系统加载器按 PT_LOAD 设好 R--/R-X/RW- 并保留相对布局 → dl_iterate_phdr 取 dlpi_addr 作为 load_bias → 四地址 = load_bias + st_value → 直接传给 Dart_InitializeParams / Dart_CreateIsolateGroup。完全绕过 Flutter Engine 与 Dart_LoadELF"},
        {"level": "源码证实", "text": "Dart_SetVMFlags 在 dart_api_impl.cc:1188 有独立定义、dart_vm.cc:431 被 Engine 调用，但编译产物无独立符号 → 推断被 LTO/ICF/--gc-sections 内联消除；边界：不得据此认定运行时存在可独立调用的入口，VM flags 是否有其他设置入口尚待实验"},
        {"level": "源码证实", "text": "Image::compiled_to_shared_object()/shared_object_start() 用的 instructions_relocated_address_ 是 gen_snapshot 写入的只读元数据（用于反推 ELF 头/build id），不是运行时重定位写入值"},
    ],

    "e2c": {
        "question": "只调用 Dart VM API，相比 Flutter Engine 缺少哪些初始化？",
        "dart_initialize_params": {
            "version": "DART_INITIALIZE_PARAMS_CURRENT_VERSION = 0x00000009",
            "vm_snapshot_data": "vm_data_->GetVMSnapshot().GetDataMapping()",
            "vm_snapshot_instructions": "vm_data_->GetVMSnapshot().GetInstructionsMapping()",
            "callbacks_required": [
                "create_group", "initialize_isolate", "shutdown_isolate",
                "cleanup_isolate", "cleanup_group", "thread_exit",
                "file_open", "file_read", "file_write", "file_close", "entropy_source",
            ],
            "not_set": ["start_kernel_isolate", "code_observer", "get_service_assets(废弃)", "Fuchsia vmex_resource"],
            "source": "dart_vm.cc:441-466",
        },
        "isolate_startup_deps": [
            {"item": "Dart_CreateIsolateGroup(script_uri, name, isolate_data, isolate_instr, flags, ...)",
             "source": "dart_isolate.cc:1133-1140"},
            {"item": "Dart_SetLibraryTagHandler / Dart_SetDeferredLoadHandler / Dart_SetMessageNotifyCallback(经 SetMessageHandlingTaskRunner) / Dart_SetThreadName / Dart_SetCurrentUserTag",
             "source": "dart_isolate.cc:497-545"},
            {"item": "Dart_ExitIsolate → Dart_IsolateMakeRunnable → Dart_EnterIsolate（MakeRunnable 时必须无 current isolate）",
             "source": "dart_isolate.cc:860-879"},
            {"item": "Root Library / 入口函数查找（InvokeMainEntrypoint 走 dart:isolate 的 _getStartMainIsolateFunction）",
             "source": "dart_isolate.cc:882-900"},
        ],
        "function_execution_deps": [
            {"item": "DartIO::InitForIsolate(may_insecurely_connect_to_all_domains_, domain_network_policy_)",
             "source": "dart_isolate.cc:674"},
            {"item": "DartUI::InitForIsolate(settings)", "source": "dart_isolate.cc:679"},
            {"item": "DartRuntimeHooks::Install(...)", "source": "dart_isolate.cc:683-685"},
            {"item": "class_library().add_provider(\"ui\", DartClassProvider(this, \"dart:ui\"))",
             "source": "dart_isolate.cc:687-690"},
            {"item": "业务单例 / 平台通道返回值 / 设备信息 / 登录态（按 App 手工处理，无法通用自动化）",
             "source": "合理推断"},
        ],
        "distinction": "「AOT Snapshot 加载并创建 Isolate」只依赖 VM API + Embedder 回调；「Flutter 业务代码运行环境真正可用」还依赖 dart:ui / dart:io natives、Runtime Hooks、Class Provider 与业务状态。前者成功不代表后者自动成功。纯 Dart 计算函数（字符串/编码/加密）通常不碰后一类依赖，这正是 E4 选函数的依据。",
    },

    "e2_implementation_skeleton": {
        "note": "仅为静态核查形成的方案骨架，本轮不编写宿主程序",
        "steps": [
            "1. ARM64 Android(bionic) 宿主，dlopen APK 内 libflutter.so；按 E2-0 的 st_value 表定位 9 个 Dart_* API（load_bias + st_value）",
            "2. dlopen libapp.so（或按 PT_LOAD 自行 mmap 整个 ELF 三段），由系统加载器保证 R--/R-X/RW- 与相对布局；dl_iterate_phdr 取 load_bias",
            "3. 四个地址 = load_bias + st_value（0x340 / 0x6a0000 / 0x4b40 / 0x6b6a40）",
            "4. 构造 Dart_InitializeParams(version=0x9, vm 两份指针, 6 个生命周期回调, file/entropy 回调)，调 Dart_Initialize，校验返回 NULL",
            "5. Dart_CreateIsolateGroup(isolate 两份指针, flags, ...) → Initialize/Shutdown 回调里做最小必要设置 → Dart_IsolateMakeRunnable",
            "6. Dart_EnterIsolate + Dart_EnterScope → Dart_Invoke 目标纯计算函数",
            "7. Dart_ExitIsolate / Dart_ShutdownIsolate / Dart_Cleanup / Dart_UnloadELF(不可用则 munmap)",
        ],
        "blocking_unknowns": [
            "create_group / initialize_isolate 等回调的最小可用实现（能否不依赖 UIDartState/TaskRunners）",
            "Dart_SetVMFlags 无独立符号时 VM flags 如何设置、是否可跳过",
            "VerifyVersionAndFeatures 对 features 字符串（compressed-pointers）的精确要求",
            "目标函数执行路径上是否触碰 dart:ui / dart:io native",
        ],
    },

    "conclusions": [
        {"level": "已证实", "text": "样本与 Dart 3.11.5 源码版本匹配、Engine revision 匹配、路线 A 符号静态定位成立（沿用 E2-0）"},
        {"level": "源码证实", "text": "VM 允许直接使用 ELF 已建立的映射；代码引用不依赖原始加载地址；运行时写入只发生在 RW 的 BSS 段，代码页保持只读"},
        {"level": "源码证实", "text": "最小可行映射单位是整个 ELF 镜像（保留 3 个 PT_LOAD 相对关系），不是四个裸 .bin；compressed-pointers 下 Data 必须经反序列化重建"},
        {"level": "ELF证实", "text": "Dart_LoadELF 系列未编入 libflutter.so；样本 .dynsym 含 4 个 GLOBAL 快照符号、3 个 PT_LOAD、48 字节 RW BSS、无动态重定位节"},
        {"level": "ELF证实", "text": "p_vaddr == p_offset 且首段 vaddr=0，故 load_bias = dlpi_addr；运行时地址严格为 load_bias + st_value"},
        {"level": "源码证实", "text": "E2-C 明确了 Engine 独有的初始化项：6 个 Embedder 回调 + LibraryTag/DeferredLoad/MessageNotify/ThreadName + LoadLibraries 四件套 + MakeRunnable 流程"},
        {"level": "合理推断", "text": "E2 最简宿主路径为 dlopen(libapp.so) + dl_iterate_phdr 求 load_bias + 直接传四地址给 VM API，可绕过 Flutter Engine 与 Dart_LoadELF"},
        {"level": "尚待实验", "text": "Dart_Initialize 是否返回 NULL、Isolate 能否脱离 Engine 建立、VM flags 设置方式、目标函数 native 依赖、跨版本符号表维护"},
    ],

    "verdict": {
        "question": "VM 能否正确接管这四份 Snapshot 工件？",
        "answer": "源码层面：能，且约束已完全明确——只要以整个 ELF 为单位建立映射、保持 3 个 PT_LOAD 相对关系、把四地址按 load_bias + st_value 传入、并通过 VerifyVersionAndFeatures，VM 就能接管。运行时层面：尚未实验，不可宣布 FAEE 已突破独立执行。",
        "next_gate": "E2 宿主程序：先验证 Dart_Initialize 返回 NULL（不启动 App、不依赖 Frida），再进 E3。",
        "this_round_stop": "未写宿主、未改 APK、未执行 VM 初始化、未开始 E3 实际运行",
    },
}

OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
print("saved:", OUT)
print("e2b answers:", len(report["e2b_answers"]))
print("conclusions:", len(report["conclusions"]))
print("verdict:", report["verdict"]["answer"][:90] + "...")
