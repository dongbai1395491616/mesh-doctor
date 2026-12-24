#!/usr/bin/env python3
"""
Generic SRun4000 captive-portal auto-login & keepalive script.
Zero external dependencies (Python 3.6+ stdlib only).
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PORTAL = "https://portal.example.internal"
DEFAULT_CONFIG = "/etc/portal-net.env"
SRUN_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
STD_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _pack_u32(msg_bytes, include_len):
    n = len(msg_bytes)
    words = []
    for i in range(0, n, 4):
        chunk = msg_bytes[i : i + 4]
        val = 0
        for idx, b in enumerate(chunk):
            val |= b << (8 * idx)
        words.append(val)
    if include_len:
        words.append(n)
    return words


def _unpack_u32(words):
    out = bytearray()
    for val in words:
        out.append(val & 0xFF)
        out.append((val >> 8) & 0xFF)
        out.append((val >> 16) & 0xFF)
        out.append((val >> 24) & 0xFF)
    return bytes(out)


def _xxtea_step(z, y, d, k_val, mask):
    m = (z >> 5) ^ ((y << 2) & mask)
    m = (m + (((y >> 3) ^ ((z << 4) & mask)) ^ (d ^ y))) & mask
    return (m + (k_val ^ z)) & mask


def xencode(msg_str, key_str):
    if not msg_str:
        return b""
    v = _pack_u32(msg_str.encode("utf-8"), True)
    k = _pack_u32(key_str.encode("utf-8"), False)
    while len(k) < 4:
        k.append(0)
    n = len(v) - 1
    z = v[n]
    delta = 0x86014019 | 0x183639A0
    rounds = 6 + 52 // (n + 1)
    d = 0
    mask = 0xFFFFFFFF
    for _ in range(rounds):
        d = (d + delta) & mask
        e = (d >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            m = _xxtea_step(z, y, d, k[(p & 3) ^ e], mask)
            z = v[p] = (v[p] + m) & mask
        y = v[0]
        m = _xxtea_step(z, y, d, k[(n & 3) ^ e], mask)
        z = v[n] = (v[n] + m) & mask
    return _unpack_u32(v)


def custom_b64encode(data_bytes):
    std = base64.b64encode(data_bytes).decode("ascii")
    return std.translate(str.maketrans(STD_ALPHA, SRUN_ALPHA))


def encode_user_info(info_dict, token):
    payload = json.dumps(info_dict, separators=(",", ":"))
    return "{SRBX1}" + custom_b64encode(xencode(payload, token))


def make_ssl_context(insecure=False):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get_text(url, timeout=10, ssl_ctx=None):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (X11; Linux) srun-keepalive/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
        return resp.geturl(), resp.read().decode("utf-8", errors="replace")


def parse_jsonp(text):
    stripped = text.strip()
    start = stripped.find("(")
    end = stripped.rfind(")")
    if start != -1 and end > start:
        return json.loads(stripped[start + 1 : end])
    return json.loads(stripped)


def load_env_file(path):
    cfg = {}
    if not path or not os.path.exists(path):
        return cfg
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                cfg[key.strip()] = val.strip()
    except PermissionError as exc:
        sys.stderr.write("[WARN] Cannot read {}: {}\n".format(path, exc))
    return cfg


def get_online_info(portal, timeout, ssl_ctx):
    ts = int(time.time() * 1000)
    cb = "jQuery1124000000000000_{}".format(ts)
    url = "{}/cgi-bin/rad_user_info?callback={}&_={}".format(portal.rstrip("/"), cb, ts)
    _, body = http_get_text(url, timeout=timeout, ssl_ctx=ssl_ctx)
    return parse_jsonp(body)


def detect_ac_id(portal, timeout, ssl_ctx, fallback="1"):
    try:
        final_url, body = http_get_text(portal.rstrip("/") + "/", timeout=timeout, ssl_ctx=ssl_ctx)
    except (urllib.error.URLError, OSError) as exc:
        sys.stderr.write("[WARN] ac_id auto-detect failed, using {}: {}\n".format(fallback, exc))
        return str(fallback)
    for text in (final_url, body[:2048]):
        match = re.search(r"[?&]ac_id=(\d+)", text) or re.search(r"index_(\d+)\.html", text)
        if match:
            return match.group(1)
    return str(fallback)


def do_login(portal, username, password, ac_id, ip, timeout, ssl_ctx):
    ts = int(time.time() * 1000)
    cb = "jQuery1124000000000000_{}".format(ts)
    q1 = urllib.parse.urlencode({"callback": cb, "username": username, "ip": ip or "", "_": ts})
    _, body1 = http_get_text("{}/cgi-bin/get_challenge?{}".format(portal.rstrip("/"), q1), timeout, ssl_ctx)
    chal = parse_jsonp(body1)
    token = chal.get("challenge")
    client_ip = ip or chal.get("client_ip") or ""
    if not token:
        raise RuntimeError("Failed to get SRun challenge: {}".format(chal))

    n_val, s_type, enc = "200", "1", "srun_bx1"
    hmd5 = hmac.new(token.encode("utf-8"), password.encode("utf-8"), hashlib.md5).hexdigest()
    info = encode_user_info(
        {"username": username, "password": password, "ip": client_ip, "acid": str(ac_id), "enc_ver": enc},
        token,
    )
    chk_parts = [username, hmd5, str(ac_id), client_ip, n_val, s_type, info]
    chksum = hashlib.sha1((token + token.join(chk_parts)).encode("utf-8")).hexdigest()

    params = {
        "callback": cb,
        "action": "login",
        "username": username,
        "password": "{MD5}" + hmd5,
        "os": "Linux",
        "name": "Linux",
        "double_stack": "0",
        "chksum": chksum,
        "info": info,
        "ac_id": str(ac_id),
        "ip": client_ip,
        "n": n_val,
        "type": s_type,
        "_": int(time.time() * 1000),
    }
    q2 = urllib.parse.urlencode(params)
    _, body2 = http_get_text("{}/cgi-bin/srun_portal?{}".format(portal.rstrip("/"), q2), timeout, ssl_ctx)
    return parse_jsonp(body2), client_ip


def parse_args():
    parser = argparse.ArgumentParser(description="SRun4000 captive-portal auto-login and keepalive")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="Env config file (default: /etc/portal-net.env)")
    parser.add_argument("--status", action="store_true", help="Only check current online status")
    parser.add_argument("--force-login", action="store_true", help="Attempt login even if already online")
    parser.add_argument("--portal", help="Override portal base URL")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout in seconds")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification if needed")
    return parser.parse_args()


def main():
    args = parse_args()
    cfg = load_env_file(args.config)
    portal = args.portal or os.environ.get("SRUN_PORTAL") or cfg.get("SRUN_PORTAL") or DEFAULT_PORTAL
    insecure_env = (os.environ.get("SRUN_INSECURE") or cfg.get("SRUN_INSECURE") or "").lower()
    ssl_ctx = make_ssl_context(insecure=args.insecure or insecure_env in ("1", "true", "yes"))

    try:
        info = get_online_info(portal, args.timeout, ssl_ctx)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        sys.stderr.write("[ERROR] Cannot reach portal {}: {}\n".format(portal, exc))
        return 2

    is_online = info.get("error") == "ok" and bool(info.get("online_ip"))
    if args.status:
        out = {"online": is_online, "error": info.get("error"), "online_ip": info.get("online_ip")}
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        return 0 if is_online else 1

    if is_online and not args.force_login:
        sys.stdout.write("[OK] Already online (ip={})\n".format(info.get("online_ip")))
        return 0

    username = os.environ.get("SRUN_USER") or cfg.get("SRUN_USER") or ""
    password = os.environ.get("SRUN_PASS") or cfg.get("SRUN_PASS") or ""
    if not username or not password:
        sys.stderr.write("[ERROR] Missing SRUN_USER or SRUN_PASS\n")
        return 2

    ac_id_cfg = os.environ.get("SRUN_AC_ID") or cfg.get("SRUN_AC_ID") or "auto"
    ip_cfg = os.environ.get("SRUN_IP") or cfg.get("SRUN_IP") or ""
    ac_id = detect_ac_id(portal, args.timeout, ssl_ctx) if ac_id_cfg == "auto" else ac_id_cfg

    try:
        res, client_ip = do_login(portal, username, password, ac_id, ip_cfg, args.timeout, ssl_ctx)
    except (urllib.error.URLError, OSError, RuntimeError, ValueError) as exc:
        sys.stderr.write("[ERROR] Login request failed: {}\n".format(exc))
        return 1

    if res.get("error") == "ok" or res.get("suc_msg") == "ip_already_online_error":
        sys.stdout.write("[OK] Login succeeded (ip={}, ac_id={})\n".format(client_ip, ac_id))
        return 0

    sys.stderr.write(
        "[ERROR] Login failed (ip={}, error={}, msg={}, ecode={})\n".format(
            client_ip, res.get("error"), res.get("error_msg"), res.get("ecode")
        )
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
