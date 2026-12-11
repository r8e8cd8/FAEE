#!/usr/bin/env python3
"""从 apk.now 版本页下载 APK 并校验，断点续传。

用法:
  python apk_now_download.py <name> <version_page_url> [out_dir]
"""
import os
import re
import subprocess
import sys
import zipfile


PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")


def curl(args, timeout=120):
    cmd = ["curl", "-sS", "-L", "--max-time", str(timeout)]
    if PROXY:
        cmd += ["-x", PROXY]
    cmd += args
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace")


def fetch(url, timeout=40):
    for _ in range(4):
        r = curl([url], timeout)
        if r.returncode == 0 and len(r.stdout) > 2000:
            return r.stdout
    return ""


def get_cdn_url(page_url):
    html = fetch(page_url)
    m = re.search(r'href="(/download/[^"]+)"', html)
    if not m:
        return None, "no /download/ link"
    dl_page = "https://apk.now" + m.group(1)

    # 第二层：/download/... 页里找 /download/log/N
    dl_html = fetch(dl_page)
    m2 = re.search(r"(/download/log/\d+)", dl_html)
    if not m2:
        # 少数情况下版本页直接给 log id
        m2 = re.search(r"(/download/log/\d+)", html)
    if not m2:
        return None, "no /download/log/ id"
    log_url = "https://apk.now" + m2.group(1)

    # 用 GET（-r 0-1023）跟随跳转，curl 会打印 effective url
    cmd = ["curl", "-sS", "-L", "-r", "0-1023", "-o", "/dev/null",
           "-w", "%{url_effective}", "--max-time", "60"]
    if PROXY:
        cmd += ["-x", PROXY]
    cmd += [log_url]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    final = r.stdout.strip()
    if ".apk" in final:
        return final, log_url
    return None, "no cdn url in redirect: " + final[-300:]


def download(cdn_url, out_path, log_path):
    """断点续传直到 zip 合法。"""
    for attempt in range(30):
        size = os.path.getsize(out_path) if os.path.exists(out_path) else 0
        cmd = ["curl", "-sS", "-L", "-C", "-", "--max-time", "180", "-o", out_path]
        if PROXY:
            cmd += ["-x", PROXY]
        cmd += [cdn_url]
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        msg = f"[dl] attempt={attempt} before={size} after={os.path.getsize(out_path) if os.path.exists(out_path) else 0} rc={r.returncode} err={r.stderr[-120:]}"
        print(msg, flush=True)
        if log_path:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        if zipfile.is_zipfile(out_path):
            return True
        if r.returncode != 0 and "already downloaded" in r.stderr.lower():
            return False
    return False


def check_flutter(apk_path):
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = z.namelist()
            flutter = [n for n in names if n.endswith("libflutter.so")]
            app = [n for n in names if n.endswith("libapp.so")]
            return bool(flutter and app), len(flutter), len(app)
    except Exception as e:
        return False, 0, 0


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    name = sys.argv[1]
    page_url = sys.argv[2]
    out_dir = sys.argv[3] if len(sys.argv) > 3 else os.path.dirname(os.path.abspath(__file__))
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, f"{name}.apk")
    log_path = os.path.join(out_dir, f"{name}.download.log")

    cdn, info = get_cdn_url(page_url)
    print(f"[info] {name} cdn={cdn} via={info}", flush=True)
    if not cdn:
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(f"FAIL: {info}\n")
        sys.exit(3)

    ok = download(cdn, out_path, log_path)
    has_flutter, nf, na = check_flutter(out_path) if ok else (False, 0, 0)
    result = f"[result] {name}: zip_ok={ok} flutter={nf} app={na} size={os.path.getsize(out_path) if os.path.exists(out_path) else 0}"
    print(result, flush=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(result + "\n")
    sys.exit(0 if has_flutter else 4)


if __name__ == "__main__":
    main()
