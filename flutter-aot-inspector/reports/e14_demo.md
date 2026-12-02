# FAEE 执行证据报告

- profile: `localsend-arm64`
- passed: **True**
- 证据汇总（9）: `66fd151`, `E10`, `E13`, `VM-Found`, `profile:localsend-arm64`, `registry:closure_invoke=verified`, `registry:named_arguments=unsupported`, `registry:readonly_field_decode=verified`, `registry:regexp_interpret_config=limited`

## 阶段状态

| 阶段 | 状态 | 摘要 |
|---|---|---|
| 01 Environment Detection | ok | device=Seeker, api=36, abi=arm64-v8a, libflutter.so:match=True, libapp.so:match=True |
| 02 Runtime Discovery | ok | 候选数=1, 选中=_parseEntry@1076387549 |
| 03 Signature Analysis | ok | name=_parseEntry, value=1, named=0, authoritative=_parseEntry(String) => ChangelogEntry |
| 04 Capability Check | ok | callable=True, checks={'positional_arguments': 'ok', 'named_arguments_api': 'unsupported', 'regexp_interpret_config': 'limited', 'profile_re… |
| 05 Execution | ok | returncode=0, pass_marks=['E9.3b-PASS'], abort_reason=-, command=FAEE_IRREGEXP=1 FAEE_DUMP=1 /data/local/tmp/faee/faee_host /data/local/tmp/… |
| 06 Result Decoding | ok | fields={'category': 0, 'scopes': [], 'breaking': 0, 'text': 'add dark mode', 'text_len': 13, 'scopes_len': 0, 'scopes_items': []} |
| 07 Validation | ok | entry=feat: add dark mode, mismatches=[], expected={'category': 0, 'category_name': 'feature', 'scopes': [], 'breaking': 0, 'text': 'add dar… |

## 01 Environment Detection

- status: **ok**
- duration_ms: 0
- evidence: `profile:localsend-arm64`
- 输出摘要: device=Seeker, api=36, abi=arm64-v8a, libflutter.so:match=True, libapp.so:match=True

## 02 Runtime Discovery

- status: **ok**
- duration_ms: 0
- evidence: `profile:localsend-arm64`, `E10`
- 输出摘要: 候选数=1, 选中=_parseEntry@1076387549

## 03 Signature Analysis

- status: **ok**
- duration_ms: 0
- evidence: `E10`, `VM-Found`
- 输出摘要: name=_parseEntry, value=1, named=0, authoritative=_parseEntry(String) => ChangelogEntry

## 04 Capability Check

- status: **ok**
- duration_ms: 0
- evidence: `registry:named_arguments=unsupported`, `registry:regexp_interpret_config=limited`, `registry:readonly_field_decode=verified`, `registry:closure_invoke=verified`, `profile:localsend-arm64`
- 输出摘要: callable=True, checks={'positional_arguments': 'ok', 'named_arguments_api': 'unsupported', 'regexp_interpret_config': 'limited', 'profile_regexp_interpret_config': 'limited', 'e9invoke_registered': True, 'readonly_field_decode': 'verified'}

## 05 Execution

- status: **ok**
- duration_ms: 345
- evidence: `profile:localsend-arm64`
- 输出摘要: returncode=0, pass_marks=['E9.3b-PASS'], abort_reason=-, command=FAEE_IRREGEXP=1 FAEE_DUMP=1 /data/local/tmp/faee/faee_host /data/local/tmp/faee e9invoke _parseEntry 's:feat: add dark m…

## 06 Result Decoding

- status: **ok**
- duration_ms: 0
- evidence: `E13`
- 输出摘要: fields={'category': 0, 'scopes': [], 'breaking': 0, 'text': 'add dark mode', 'text_len': 13, 'scopes_len': 0, 'scopes_items': []}

## 07 Validation

- status: **ok**
- duration_ms: 0
- evidence: `E13`, `66fd151`
- 输出摘要: entry=feat: add dark mode, mismatches=[], expected={'category': 0, 'category_name': 'feature', 'scopes': [], 'breaking': 0, 'text': 'add dark mode'}

## 字段语义对比

| 字段 | 预期 | 实际 |
|---|---|---|
| category | feature (0) | 0 |
| scopes | [] | [] |
| breaking | 0 | 0 |
| text | 'add dark mode' | 'add dark mode' |

## 证据来源说明

- `E10` / `VM-Found`：来自 e10sig 扫描与 e9invoke n:0 权威签名探测。
- `E9.3b`：真实 Closure 经 Dart_InvokeClosure 执行（agent 原始 stdout 保留在 05 Execution 报告内）。
- `E13` / `66fd151`：四字段只读解码与源码语义验证基线。
- `registry:<cap>=<status>` / `profile:<id>`：能力状态来自 Capability Registry 与 Runtime Profile。
