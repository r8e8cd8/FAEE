# FAEE 执行证据报告

- profile: `localsend-arm64`
- passed: **False**
- 证据汇总（7）: `E10`, `VM-Found`, `profile:localsend-arm64`, `registry:closure_invoke=verified`, `registry:named_arguments=unsupported`, `registry:readonly_field_decode=verified`, `registry:regexp_interpret_config=limited`

## 阶段状态

| 阶段 | 状态 | 摘要 |
|---|---|---|
| 01 Environment Detection | ok | device=Seeker, api=36, abi=arm64-v8a, libflutter.so:match=True, libapp.so:match=True |
| 02 Runtime Discovery | ok | 候选数=1, 选中=_remainingTimeLong@1087183424 |
| 03 Signature Analysis | ok | name=_remainingTimeLong, value=0, named=1, authoritative=_remainingTimeLong({required num h, required num m}) => String |
| 04 Capability Check | failed | callable=False, checks={'positional_arguments': 'ok_zero_arg', 'named_arguments_api': 'unsupported', 'regexp_interpret_config': 'limited', '… |
| 05 Execution | skipped | returncode=None, pass_marks=None, abort_reason=-, command= |
| 06 Result Decoding | skipped | fields=None |
| 07 Validation | skipped | entry=None, mismatches=None, expected=None |

## 01 Environment Detection

- status: **ok**
- duration_ms: 0
- evidence: `profile:localsend-arm64`
- 输出摘要: device=Seeker, api=36, abi=arm64-v8a, libflutter.so:match=True, libapp.so:match=True

## 02 Runtime Discovery

- status: **ok**
- duration_ms: 0
- evidence: `profile:localsend-arm64`, `E10`
- 输出摘要: 候选数=1, 选中=_remainingTimeLong@1087183424

## 03 Signature Analysis

- status: **ok**
- duration_ms: 0
- evidence: `E10`, `VM-Found`
- 输出摘要: name=_remainingTimeLong, value=0, named=1, authoritative=_remainingTimeLong({required num h, required num m}) => String

## 04 Capability Check

- status: **failed**
- duration_ms: 0
- evidence: `registry:named_arguments=unsupported`, `registry:regexp_interpret_config=limited`, `registry:readonly_field_decode=verified`, `registry:closure_invoke=verified`, `profile:localsend-arm64`
- errors:
  - 函数含 1 个命名参数，named_arguments=unsupported：Dart_InvokeClosure 与 Dart_Invoke 的公开 API 均无 arg_names 参数；源码注释明确 'This API does not provide a way to pass named parameters.'。
- 阻断: `NAMED_ARGUMENTS_UNSUPPORTED` / blocked — Dart_InvokeClosure 公开 API 无 arg_names；此为 P1 未解决，不改 agent、不伪造参数。
- 输出摘要: callable=False, checks={'positional_arguments': 'ok_zero_arg', 'named_arguments_api': 'unsupported', 'regexp_interpret_config': 'limited', 'profile_regexp_interpret_config': 'limited', 'e9invoke_registered': True, 'readonly_field_decode': 'verified'}

## 05 Execution

- status: **skipped**
- duration_ms: 0
- evidence: 无
- 输出摘要: returncode=None, pass_marks=None, abort_reason=-, command=

## 06 Result Decoding

- status: **skipped**
- duration_ms: 0
- evidence: 无
- 输出摘要: fields=None

## 07 Validation

- status: **skipped**
- duration_ms: 0
- evidence: 无
- 输出摘要: entry=None, mismatches=None, expected=None

## 证据来源说明

- `E10` / `VM-Found`：来自 e10sig 扫描与 e9invoke n:0 权威签名探测。
- `E9.3b`：真实 Closure 经 Dart_InvokeClosure 执行（agent 原始 stdout 保留在 05 Execution 报告内）。
- `E13` / `66fd151`：四字段只读解码与源码语义验证基线。
- `registry:<cap>=<status>` / `profile:<id>`：能力状态来自 Capability Registry 与 Runtime Profile。
