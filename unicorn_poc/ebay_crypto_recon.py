#!/usr/bin/env python3
"""闭源 Flutter App 的「具体加密函数」前置复核。

用途：在把某个 App 列入「具体函数 = 哪种魔改算法」目标前，先用可执行二进制里的
硬锚点判断当前工具链是否能定位函数，而不是凭字段字符串（如 RSA_ECB_PKCS1Padding）
猜测。只读扫描，不调用真机，不修改样本。

检查项：
  1. SHA-256 标准 K 常量（64 个 32-bit LE）是否成组出现；
  2. AES S-box 前 16 字节 / 完整 256 字节表是否出现；
  3. 加密库 package 字符串（package:crypto、pointycastle、encrypt 等）；
  4. 可选：E18e 机器码差分报告里是否有已验证 hash 家族。

输出 JSON  verdict：
  - CONCRETE_TARGET_PLAUSIBLE：存在可执行常量锚点，可继续做函数级取证；
  - NO_CONCRETE_CRYPTO_ANCHOR：未发现本工具链可定位的具体函数锚点；
    这只说明「当前方法不能给出具体函数=算法结论」，不等于 App 没有加密。
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import struct

SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

CRYPTO_PACKAGE_HINTS = (
    "package:crypto/",
    "package:pointycastle/",
    "package:encrypt/",
    "package:cryptography/",
)


def find_all(blob: bytes, pattern: bytes, limit: int = 8):
    hits = []
    pos = 0
    while len(hits) < limit:
        idx = blob.find(pattern, pos)
        if idx < 0:
            break
        hits.append(hex(idx))
        pos = idx + 1
    return hits


def scan(path: str, e18e_report: str | None):
    blob = open(path, "rb").read()
    sha_k_hits = {}
    for k in SHA256_K:
        hits = find_all(blob, struct.pack("<I", k), limit=2)
        if hits:
            sha_k_hits[hex(k)] = hits

    aes_hits = {
        "sbox16": find_all(blob, AES_SBOX[:16], limit=2),
        "sbox256": find_all(blob, AES_SBOX, limit=2),
    }

    package_hits = {}
    for hint in CRYPTO_PACKAGE_HINTS:
        package_hits[hint] = find_all(blob, hint.encode("ascii"), limit=4)

    e18e = None
    if e18e_report and os.path.isfile(e18e_report):
        report = json.load(open(e18e_report, encoding="utf-8"))
        e18e = {
            "path": os.path.abspath(e18e_report),
            "family": len(report.get("family", [])),
            "others": len(report.get("others", [])),
        }

    sha_group = len(sha_k_hits) >= 8
    aes_table = bool(aes_hits["sbox256"])
    e18e_family = bool(e18e and e18e["family"])
    plausible = sha_group or aes_table or e18e_family

    return {
        "input": {
            "libapp": os.path.abspath(path),
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        },
        "sha256_k_constants": {
            "matched_values": len(sha_k_hits),
            "total_values": len(SHA256_K),
            "hits": sha_k_hits,
        },
        "aes_sbox": aes_hits,
        "crypto_package_hints": package_hits,
        "e18e": e18e,
        "verdict": "CONCRETE_TARGET_PLAUSIBLE" if plausible else "NO_CONCRETE_CRYPTO_ANCHOR",
        "note": (
            "字符串常量（如 RSA_ECB_PKCS1Padding）不等于可执行加密函数；"
            "本工具需要机器码常量/已验证 hash 家族作为定位锚点。"
        ),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("libapp")
    ap.add_argument("--out", required=True, help="输出 JSON 路径")
    ap.add_argument("--e18e-report", help="可选：e18e_report.json")
    args = ap.parse_args()

    result = scan(args.libapp, args.e18e_report)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, ensure_ascii=False)
    print("verdict=" + result["verdict"])
    print("sha256_k=%d/%d aes_sbox256=%s e18e_family=%s" % (
        result["sha256_k_constants"]["matched_values"],
        result["sha256_k_constants"]["total_values"],
        bool(result["aes_sbox"]["sbox256"]),
        result["e18e"]["family"] if result["e18e"] else "n/a",
    ))
    print("report=" + os.path.abspath(args.out))


if __name__ == "__main__":
    main()
