package com.faee.unidbg.dart;

/**
 * Dart 3.10.8 预定义 class id（来源：dart-lang/sdk tag 3.10.8 runtime/vm/class_id.h）。
 * 已用真机 dump 交叉验证：cid 62 样本 +8 为 double 100.0；cid 171 为 Null 对象；94/95 为字符串。
 * 仅收录本模块用到的条目；其他版本的 Dart 布局不同，必须按版本 Profile 单独提供（U9）。
 */
public final class ClassIds {
    public static final int CLASS = 5;
    public static final int FUNCTION = 7;
    public static final int FIELD = 11;
    public static final int CODE = 18;
    public static final int OBJECT_POOL = 23;
    public static final int CONTEXT = 29;
    public static final int INSTANCE = 45;
    public static final int TYPE_ARGUMENTS = 47;
    public static final int TYPE = 49;
    public static final int FUNCTION_TYPE = 50;
    public static final int TYPE_PARAMETER = 52;
    public static final int CLOSURE = 57;
    public static final int MINT = 61;
    public static final int DOUBLE = 62;
    public static final int BOOL = 63;
    public static final int MAP = 86;
    public static final int CONST_MAP = 87;
    public static final int ARRAY = 90;
    public static final int IMMUTABLE_ARRAY = 91;
    public static final int GROWABLE_OBJECT_ARRAY = 92;
    public static final int STRING = 93;
    public static final int ONE_BYTE_STRING = 94;
    public static final int TWO_BYTE_STRING = 95;
    public static final int NULL = 171;

    private static final String[] NAMES = new String[176];

    static {
        NAMES[0] = "Illegal"; NAMES[1] = "NativePointer"; NAMES[2] = "FreeListElement";
        NAMES[3] = "ForwardingCorpse"; NAMES[4] = "Object";
        String[] internal = {"Class", "PatchClass", "Function", "TypeParameters", "ClosureData",
                "FfiTrampolineData", "Field", "Script", "Library", "Namespace", "KernelProgramInfo",
                "WeakSerializationReference", "WeakArray", "Code", "Bytecode", "Instructions",
                "InstructionsSection", "InstructionsTable", "ObjectPool", "PcDescriptors",
                "CodeSourceMap", "CompressedStackMaps", "LocalVarDescriptors", "ExceptionHandlers",
                "Context", "ContextScope", "Sentinel", "SingleTargetCache",
                "MonomorphicSmiableCall", "CallSiteData", "UnlinkedCall", "ICData",
                "MegamorphicCache", "SubtypeTestCache", "LoadingUnit", "Error", "ApiError",
                "LanguageError", "UnhandledException", "UnwindError"};
        for (int i = 0; i < internal.length; i++) {
            NAMES[5 + i] = internal[i];
        }
        String[] singletons = {"Instance", "LibraryPrefix", "TypeArguments", "AbstractType", "Type",
                "FunctionType", "RecordType", "TypeParameter", "FinalizerBase", "Finalizer",
                "NativeFinalizer", "FinalizerEntry", "Closure", "Number", "Integer", "Smi", "Mint",
                "Double", "Bool", "Float32x4", "Int32x4", "Float64x2", "Record", "TypedDataBase",
                "TypedData", "ExternalTypedData", "TypedDataView", "Pointer", "DynamicLibrary",
                "Capability", "ReceivePort", "SendPort", "StackTrace", "SuspendState", "RegExp",
                "WeakProperty", "WeakReference", "MirrorReference", "FutureOr", "UserTag",
                "TransferableTypedData"};
        for (int i = 0; i < singletons.length; i++) {
            NAMES[45 + i] = singletons[i];
        }
        NAMES[86] = "Map"; NAMES[87] = "ConstMap"; NAMES[88] = "Set"; NAMES[89] = "ConstSet";
        NAMES[90] = "Array"; NAMES[91] = "ImmutableArray"; NAMES[92] = "GrowableObjectArray";
        NAMES[93] = "String"; NAMES[94] = "OneByteString"; NAMES[95] = "TwoByteString";
        NAMES[168] = "ByteDataView"; NAMES[169] = "UnmodifiableByteDataView"; NAMES[170] = "ByteBuffer";
        NAMES[171] = "Null"; NAMES[172] = "Dynamic"; NAMES[173] = "Void"; NAMES[174] = "Never";
    }

    private ClassIds() {
    }

    public static String name(int cid) {
        if (cid >= 0 && cid < NAMES.length && NAMES[cid] != null) {
            return NAMES[cid];
        }
        return "UserClass(" + cid + ")";
    }
}
