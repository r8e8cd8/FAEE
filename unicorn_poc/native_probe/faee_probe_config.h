/* 自动生成，请勿手改；重跑 gen_probe_config.py 更新。 */
#ifndef FAEE_PROBE_CONFIG_H
#define FAEE_PROBE_CONFIG_H

#ifdef FAEE_PROFILE_LOCAL
/* LocalSend 3.11.5 — 由 gen_probe_config.py 从符号表生成 */
#define FAEE_PROFILE_NAME "LocalSend 3.11.5"
#define FAEE_VM_SYMS_ENTRIES \
    { "Dart_Initialize", 0xa1a72c }, \
    { "Dart_CreateIsolateGroup", 0xa1de38 }, \
    { "Dart_CurrentIsolate", 0xa1eacc }, \
    { "Dart_EnterIsolate", 0xa1ebf8 }, \
    { "Dart_ExitIsolate", 0xa1ed4c }, \
    { "Dart_ShutdownIsolate", 0xa1e694 }, \
    { "Dart_EnterScope", 0xa2057c }, \
    { "Dart_ExitScope", 0xa207dc }, \
    { "Dart_IsolateMakeRunnable", 0xa1ee60 }, \
    { "Dart_Invoke", 0xa2c430 }, \
    { "Dart_LookupLibrary", 0xa3212c }, \
    { "Dart_RootLibrary", 0xa308a8 }, \
    { "Dart_LibraryUrl", 0xa31cf8 }, \
    { "Dart_GetClass", 0xa30b98 }, \
    { "Dart_NewStringFromCString", 0xa24634 }, \
    { "Dart_NewInteger", 0xa232cc }, \
    { "Dart_NewBoolean", 0xa24278 }, \
    { "Dart_StringToCString", 0xa24fac }, \
    { "Dart_IntegerToInt64", 0xa23b50 }, \
    { "Dart_BooleanValue", 0xa242fc }, \
    { "Dart_IsError", 0xa15e7c }, \
    { "Dart_GetError", 0xa16948 }, \
    { "Dart_IsNull", 0xa20ae0 }, \
    { "Dart_IsString", 0xa2168c }, \
    { "Dart_IsInteger", 0xa212b0 }, \
    { "Dart_IsLibrary", 0xa21c18 }, \
    { "Dart_GetField", 0xa2d400 }, \
    { "Dart_InvokeClosure", 0xa2cd7c }, \
    { "Dart_NewList", 0xa25a24 }, \
    { "Dart_ToString", 0xa1856c }, \
    { "Dart_IsList", 0xa2187c }, \
    { "Dart_ListLength", 0xa2618c },
#define FAEE_APP_SYMS_ENTRIES \
    { "_kDartVmSnapshotData", 0x340 }, \
    { "_kDartVmSnapshotInstructions", 0x6a0000 }, \
    { "_kDartIsolateSnapshotData", 0x4b40 }, \
    { "_kDartIsolateSnapshotInstructions", 0x6b6a40 },
#define FAEE_DART_INIT_FIRST32 \
    { 0xfd, 0x7b, 0xba, 0xa9, 0xfc, 0x6f, 0x01, 0xa9, 0xfa, 0x67, 0x02, 0xa9, 0xf8, 0x5f, 0x03, 0xa9, 0xf6, 0x57, 0x04, 0xa9, 0xf4, 0x4f, 0x05, 0xa9, 0xff, 0x43, 0x18, 0xd1, 0x5b, 0xd0, 0x3b, 0xd5 }
#define FAEE_FLAGS_INITIALIZED_ADDR 0xaf70ecUL
#define FAEE_FLAG_PRECOMPILED_MODE_ADDR 0xaf10b8UL
#define FAEE_FLAG_INTERPRET_IRREGEXP_ADDR 0xaf5170UL
#define FAEE_NULL_SENTINEL 0xaea1d0UL
#define FAEE_VM_ISOLATE_ADDR 0xaf8868UL
#define FAEE_REVERSE_PC_ADDR 0x955dbcUL
#define FAEE_EMUTLS_WRAPPER_ADDR 0xaea888UL
#define FAEE_EMUTLS_GET_ADDR 0x4a4670UL
#define FAEE_LSE_FLAG_ADDR 0xaea8ccUL
#define FAEE_DLRT_0 0x966794UL
#define FAEE_DLRT_1 0x966cc4UL
#define FAEE_DLRT_2 0x966c24UL
#define FAEE_RW1_VADDR 0xa80780UL
#define FAEE_RW1_LEN 0x58880UL
#define FAEE_RW2_VADDR 0xae8788UL
#define FAEE_RW2_LEN 0x15f28UL
#define FAEE_VM_INSTR_SZ 0x92704UL
#define FAEE_ISO_INSTR_SZ 0x7762032UL
#define FAEE_FLUTTER_GLOBAL 0xae9938UL
#define FAEE_PP_GETTER 0x0UL
#define FAEE_MAIN_BODY 0x0UL
#else
/* BilldDesk 3.10.8 — 由 gen_probe_config.py 从符号表生成 */
#define FAEE_PROFILE_NAME "BilldDesk 3.10.8"
#define FAEE_VM_SYMS_ENTRIES \
    { "Dart_Initialize", 0x9eb23c }, \
    { "Dart_CreateIsolateGroup", 0x9ecb3c }, \
    { "Dart_CurrentIsolate", 0x9ed7cc }, \
    { "Dart_EnterIsolate", 0x9ed8f8 }, \
    { "Dart_ExitIsolate", 0x9eda4c }, \
    { "Dart_ShutdownIsolate", 0x9ed394 }, \
    { "Dart_EnterScope", 0x9ef27c }, \
    { "Dart_ExitScope", 0x9ef4dc }, \
    { "Dart_IsolateMakeRunnable", 0x9edb60 }, \
    { "Dart_Invoke", 0x9fb04c }, \
    { "Dart_LookupLibrary", 0xa00cfc }, \
    { "Dart_RootLibrary", 0x9ff478 }, \
    { "Dart_LibraryUrl", 0xa008c8 }, \
    { "Dart_GetClass", 0x9ff768 }, \
    { "Dart_NewStringFromCString", 0x9f3278 }, \
    { "Dart_NewInteger", 0x9f1fc8 }, \
    { "Dart_NewBoolean", 0x9f2ebc }, \
    { "Dart_StringToCString", 0x9f3bf0 }, \
    { "Dart_IntegerToInt64", 0x9f2794 }, \
    { "Dart_BooleanValue", 0x9f2f40 }, \
    { "Dart_IsError", 0x9e698c }, \
    { "Dart_GetError", 0x9e7458 }, \
    { "Dart_IsNull", 0x9ef7e0 }, \
    { "Dart_IsString", 0x9f0388 }, \
    { "Dart_IsInteger", 0x9effac }, \
    { "Dart_IsLibrary", 0x9f0914 }, \
    { "Dart_GetField", 0x9fc014 }, \
    { "Dart_InvokeClosure", 0x9fb994 }, \
    { "Dart_NewList", 0x9f4668 }, \
    { "Dart_ToString", 0x9e907c }, \
    { "Dart_IsList", 0x9f0578 }, \
    { "Dart_ListLength", 0x9f4dd0 },
#define FAEE_APP_SYMS_ENTRIES \
    { "_kDartVmSnapshotData", 0x340 }, \
    { "_kDartVmSnapshotInstructions", 0x210000 }, \
    { "_kDartIsolateSnapshotData", 0x4ac0 }, \
    { "_kDartIsolateSnapshotInstructions", 0x226940 },
#define FAEE_DART_INIT_FIRST32 \
    { 0xfe, 0x4f, 0xbf, 0xa9, 0x00, 0x03, 0x00, 0xb4, 0x08, 0x00, 0x40, 0xb9, 0x1f, 0x25, 0x00, 0x71, 0x21, 0x03, 0x00, 0x54, 0xf3, 0x03, 0x00, 0xaa, 0xc2, 0x06, 0x00, 0xd0, 0x42, 0x60, 0x19, 0x91 }
#define FAEE_FLAGS_INITIALIZED_ADDR 0xac4014UL
#define FAEE_FLAG_PRECOMPILED_MODE_ADDR 0xabdae0UL
#define FAEE_FLAG_INTERPRET_IRREGEXP_ADDR 0xac1b80UL
#define FAEE_NULL_SENTINEL 0xab6e78UL
#define FAEE_VM_ISOLATE_ADDR 0xac5750UL
#define FAEE_REVERSE_PC_ADDR 0x928770UL
#define FAEE_EMUTLS_WRAPPER_ADDR 0xab74f0UL
#define FAEE_EMUTLS_GET_ADDR 0x480620UL
#define FAEE_LSE_FLAG_ADDR 0xab751cUL
#define FAEE_DLRT_0 0x938cf0UL
#define FAEE_DLRT_1 0x939220UL
#define FAEE_DLRT_2 0x939180UL
#define FAEE_RW1_VADDR 0xa4e970UL
#define FAEE_RW1_LEN 0x57690UL
#define FAEE_RW2_VADDR 0xab5470UL
#define FAEE_RW2_LEN 0x15590UL
#define FAEE_VM_INSTR_SZ 0x16a20UL
#define FAEE_ISO_INSTR_SZ 0x767070UL
#define FAEE_FLUTTER_GLOBAL 0xab6620UL
#define FAEE_PP_GETTER 0x2bde10UL
#define FAEE_MAIN_BODY 0x7bf780UL
#endif

#endif /* FAEE_PROBE_CONFIG_H */
