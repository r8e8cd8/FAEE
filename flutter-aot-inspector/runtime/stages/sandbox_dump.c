    /* ---- FAEE-SANDBOX-DUMP（由 runtime/host_variant.py 注入到生成变体；基线 faee_host.c 不含此段）----
     * 用法: faee_host <dir> e21dump [text | hex:<UTF-8 字节 hex>]
     * 只调用官方 Dart_NewStringFromCString / Dart_StringToCString 创建并验证一个真实 String，
     * 然后只读 dump 对象头与 slots，供离线独立 decode 与 Unicorn 重放。
     * 不构造 fake handle、不改 VM 元数据；偏移全部来自变体替换后的符号（NULL_SENTINEL）。 */
    if (strcmp(stage, "e21dump") == 0) {
        const char* raw = (argc > 3) ? argv[3] : "FAEE-sandbox-probe";
        static char text[8192];
        size_t tlen = 0;
        if (strncmp(raw, "hex:", 4) == 0) {
            const char* p = raw + 4;
            size_t n = strlen(p);
            if (n == 0 || (n % 2) != 0 || (n / 2) >= sizeof(text)) {
                printf("[E21DUMP-FAIL] bad hex text (length=%d)\n", (int)n); return 2;
            }
            for (size_t i = 0; i < n; i += 2) {
                int v = 0, bad = 0;
                for (int k = 0; k < 2; k++) {
                    char ch = p[i + k];
                    int d = (ch >= '0' && ch <= '9') ? ch - '0'
                          : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10
                          : (ch >= 'A' && ch <= 'F') ? ch - 'A' + 10 : -1;
                    if (d < 0) bad = 1;
                    v = (v << 4) | (d < 0 ? 0 : d);
                }
                if (bad || v == 0) { printf("[E21DUMP-FAIL] bad hex at %d\n", (int)i); return 2; }
                text[tlen++] = (char)v;
            }
            text[tlen] = 0;
        } else {
            strncpy(text, raw, sizeof(text) - 1);
            text[sizeof(text) - 1] = 0;
            tlen = strlen(text);
        }
        if (tlen == 0) { printf("[E21DUMP-FAIL] empty text\n"); return 2; }
        static const uintptr_t NULL_SENTINEL = 0x0aea1d0; /* 由 host_variant 按 profile 替换 */
        FN(S_ENTER_SCOPE, Dart_EnterScope_fn)();
        uintptr_t nul0 = *(uintptr_t*)(g_bias_flutter + NULL_SENTINEL);
        uintptr_t hb = nul0 & 0xFFFFFFFF00000000ULL;
        Dart_Handle h = FN(S_NEWSTR, Dart_NewStr_fn)(text);
        if (FN(S_IS_ERROR, Dart_IsError_fn)(h)) {
            printf("[E21DUMP-FAIL] %s\n", FN(S_GET_ERROR, Dart_GetError_fn)(h));
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        const char* cs = NULL;
        if (FN(S_IS_ERROR, Dart_IsError_fn)(FN(S_STR_TO_CSTR, Dart_StrToC_fn)(h, &cs))) {
            printf("[E21DUMP-FAIL] Dart_StringToCString: %s\n",
                   FN(S_GET_ERROR, Dart_GetError_fn)(h));
            FN(S_EXIT_SCOPE, Dart_ExitScope_fn)(); return 1;
        }
        uintptr_t op = *(uintptr_t*)h;
        uintptr_t u = op - 1;
        uint32_t tags = *(uint32_t*)u;
        int cid = (int)((tags >> 12) & 0xFFFFF);
        int32_t len_smi = *(int32_t*)(u + 8);
        int units = len_smi >> 1;
        int nbytes = (cid == 95) ? units * 2 : units;
        /* 16 个固定头槽（兼容 E21 旧格式）+ 数据区按 4 字节向上取整 */
        int nslots = 16 + ((nbytes > 0 ? nbytes : 0) + 3) / 4;
        if (nslots > 16 + 4096 / 2) { printf("[E21DUMP-FAIL] object too large\n"); return 1; }
        printf("[E21DUMP] hb=0x%lx null=0x%lx tagged=0x%llx untagged=0x%llx cid=%d\n",
               (unsigned long)hb, (unsigned long)nul0,
               (unsigned long long)op, (unsigned long long)u, cid);
        printf("[E21DUMP] truth=\"%s\" len=%d\n", cs ? cs : "?", cs ? (int)strlen(cs) : -1);
        printf("[E21DUMP] nslots=%d\n", nslots);
        for (int i = 0; i < nslots; i++)
            printf("[E21DUMP] slot[%d]=0x%08x\n", i, *(uint32_t*)(u + i * 4));
        FN(S_EXIT_SCOPE, Dart_ExitScope_fn)();
        return 0;
    }

