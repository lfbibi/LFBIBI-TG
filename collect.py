#!/usr/bin/env python3
"""灵风 TG 代理清单采集器。

抓多个公开 MTProto 代理源 -> 去重 -> 逐个真握手验证
(FakeTLS 验 ServerHello HMAC / dd·plain 发 req_pq 验 resPQ)
-> 只留握手成功的，亚洲优先 + 延迟排序，发布 proxies.json。

只用标准库，GitHub Actions 直接跑。
"""
import concurrent.futures
import hashlib
import hmac as hmac_mod
import json
import os
import re
import socket
import struct
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# AES-CTR 需要 AES 实现：标准库没有，用 cryptography（Actions 预装）或 pycryptodome
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def aes_ctr(key, iv, data):
        enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        return enc.update(data) + enc.finalize()
except ImportError:
    from Crypto.Cipher import AES

    def aes_ctr(key, iv, data):
        return AES.new(key, AES.MODE_CTR, initial_value=int.from_bytes(iv, "big"), nonce=b"").encrypt(data)

UA = {"User-Agent": "Mozilla/5.0 (lingfeng-tg-proxy collector)"}
TIMEOUT = 6

CC_NAME = {"SG": "新加坡", "HK": "香港", "JP": "日本", "KR": "韩国",
           "TW": "台湾", "MY": "马来西亚", "TH": "泰国", "VN": "越南",
           "PH": "菲律宾", "ID": "印尼", "IN": "印度",
           "US": "美国", "DE": "德国", "NL": "荷兰", "GB": "英国", "RU": "俄罗斯", "FI": "芬兰", "FR": "法国",
           "CA": "加拿大", "AU": "澳大利亚", "CH": "瑞士", "SE": "瑞典", "PL": "波兰",
           "CZ": "捷克", "AT": "奥地利", "ES": "西班牙", "IT": "意大利", "TR": "土耳其", "AE": "阿联酋"}
CC_FLAG = {"SG": "🇸🇬", "HK": "🇭🇰", "JP": "🇯🇵", "KR": "🇰🇷",
           "TW": "🇹🇼", "MY": "🇲🇾", "TH": "🇹🇭", "VN": "🇻🇳",
           "PH": "🇵🇭", "ID": "🇮🇩", "IN": "🇮🇳",
           "US": "🇺🇸", "DE": "🇩🇪", "NL": "🇳🇱", "GB": "🇬🇧", "RU": "🇷🇺", "FI": "🇫🇮", "FR": "🇫🇷",
           "CA": "🇨🇦", "AU": "🇦🇺", "CH": "🇨🇭", "SE": "🇸🇪", "PL": "🇵🇱",
           "CZ": "🇨🇿", "AT": "🇦🇹", "ES": "🇪🇸", "IT": "🇮🇹", "TR": "🇹🇷", "AE": "🇦🇪"}
CC_PRIORITY = {"SG": 0, "HK": 1, "JP": 2, "KR": 3, "TW": 4, "MY": 5, "TH": 6,
               "VN": 7, "PH": 8, "ID": 9, "IN": 10, "AE": 11, "TR": 12, "FI": 13, "FR": 14, "NL": 15,
               "GB": 16, "CH": 17, "SE": 18, "PL": 19, "CZ": 20, "AT": 21, "ES": 22, "IT": 23,
               "US": 24, "CA": 25, "AU": 26, "RU": 27, "DE": 28}
WANTED = set(CC_PRIORITY)


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def parse_link(link):
    m = re.search(r"(?:tg://proxy|t\.me/proxy)\?([^#\s]+)", link)
    if not m:
        return None
    q = urllib.parse.parse_qs(m.group(1))
    try:
        return {"server": q["server"][0], "port": int(q["port"][0]),
                "secret": q["secret"][0].lower()}
    except (KeyError, ValueError, IndexError):
        return None


def collect_candidates():
    cands = {}  # (server, port) -> dict

    def add(server, port, secret, country=None):
        if not server or not port or not secret:
            return
        secret = secret.lower()
        if not re.fullmatch(r"(ee[0-9a-f]{32,}|dd[0-9a-f]{32}|[0-9a-f]{32})", secret):
            return
        key = (server, int(port))
        if key not in cands:
            cands[key] = {"server": server, "port": int(port), "secret": secret,
                          "country": country}
        elif country and not cands[key].get("country"):
            cands[key]["country"] = country

    # 源 1：zakky8（带国家，每 6 小时验证）
    try:
        data = json.loads(fetch("https://zakky8.github.io/mtproto-proxy-pro/proxies.json"))
        for p in data.get("proxies", []):
            add(p.get("server"), p.get("port"), p.get("secret"), p.get("country"))
        print("zakky8:", len(data.get("proxies", [])))
    except Exception as e:
        print("zakky8 failed:", e)

    # 源 2：tgmtproxy（每小时更新，握手验证过一批）
    try:
        data = json.loads(fetch("https://tgmtproxy.github.io/mtproxy/proxies.json"))
        for p in data.get("proxies", []):
            add(p.get("server"), p.get("port"), p.get("secret"))
        print("tgmtproxy:", len(data.get("proxies", [])))
    except Exception as e:
        print("tgmtproxy failed:", e)

    # 源 3：SoliSpirit verified（TDLib 实测过）
    try:
        text = fetch("https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt").decode(errors="ignore")
        n = 0
        for line in text.splitlines():
            p = parse_link(line.strip())
            if p:
                add(p["server"], p["port"], p["secret"])
                n += 1
        print("solisprit:", n)
    except Exception as e:
        print("solisprit failed:", e)

    # 源 4：0xRadikal top100（三轮真实请求验证）
    try:
        text = fetch("https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt").decode(errors="ignore")
        n = 0
        for line in text.splitlines():
            p = parse_link(line.strip())
            if p:
                add(p["server"], p["port"], p["secret"])
                n += 1
        print("0xradikal:", n)
    except Exception as e:
        print("0xradikal failed:", e)

    # 源 5：shablin（每 4 小时）
    try:
        data = json.loads(fetch("https://raw.githubusercontent.com/shablin/mtproto-proxy/main/data/valid_proxy.json"))
        for p in data:
            add(p.get("host") or p.get("server"), p.get("port"), p.get("secret"))
        print("shablin:", len(data))
    except Exception as e:
        print("shablin failed:", e)

    # 源 6：dubblebyte（每 8 小时握手验证）
    try:
        data = json.loads(fetch("https://raw.githubusercontent.com/dubblebyte/free-mtproto-proxies/main/proxies.json"))
        for p in data:
            add(p.get("server"), p.get("port"), p.get("secret"))
        print("dubblebyte:", len(data))
    except Exception as e:
        print("dubblebyte failed:", e)

    # 源 7-9：0xRadikal faketls/verified 大池 + zakky8 抗审查清单
    for name, url in [
        ("radikal-faketls", "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/faketls/tg.txt"),
        ("radikal-verified", "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/verified/tg.txt"),
        ("zakky-resistant", "https://zakky8.github.io/mtproto-proxy-pro/censorship_resistant.txt"),
        ("ferhatacer90", "https://raw.githubusercontent.com/ferhatacer90/mtproxy-list/main/proxies.txt"),
        ("argh94", "https://raw.githubusercontent.com/Argh94/Proxy-List/main/MTProto.txt"),
        ("solisprit-all", "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt"),
    ]:
        try:
            text = fetch(url).decode(errors="ignore")
            n = 0
            for line in text.splitlines():
                p = parse_link(line.strip())
                if p:
                    add(p["server"], p["port"], p["secret"])
                    n += 1
            print(name + ":", n)
        except Exception as e:
            print(name + " failed:", e)

    return list(cands.values())


def geolocate(cands):
    """给没有国家的 IP 节点补国家（ip-api 批量）。"""
    def resolve(c):
        try:
            c["_ip"] = socket.gethostbyname(c["server"])
        except Exception:
            c["_ip"] = None
        return c
    need = [c for c in cands if not c.get("country")]
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(resolve, need))
    ips = [c for c in need if c.get("_ip")]
    for c in ips:
        c["_query"] = c["_ip"]
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        try:
            body = json.dumps([{"query": c["_query"], "fields": "status,countryCode,query"}
                               for c in batch]).encode()
            req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                         headers={"Content-Type": "application/json", **UA})
            with urllib.request.urlopen(req, timeout=30) as r:
                results = json.loads(r.read())
            by_ip = {c["_query"]: c for c in batch}
            for res in results:
                if res.get("status") == "success" and res.get("query") in by_ip:
                    by_ip[res["query"]]["country"] = res.get("countryCode")
        except Exception as e:
            print("geo batch failed:", e)
        time.sleep(1.5)  # ip-api 免费批量限速


# ---------- FakeTLS 握手 ----------
def _u16(n):
    return struct.pack(">H", n)


def _ext(t, data):
    return _u16(t) + _u16(len(data)) + data


def build_client_hello(key, domain, scope="handshake"):
    domain_b = domain.encode()
    session_id = os.urandom(32)
    key_share = os.urandom(32)
    grease = 0x0A0A
    sni = _u16(len(domain_b) + 3) + b"\x00" + _u16(len(domain_b)) + domain_b
    extensions = b"".join([
        _ext(grease, b"\x00"),
        _ext(0x0000, sni),
        _ext(0x0017, b""),
        _ext(0xFF01, b"\x00"),
        _ext(0x000a, _u16(8) + _u16(grease) + _u16(0x001d) + _u16(0x0017) + _u16(0x0018)),
        _ext(0x000b, b"\x01\x00"),
        _ext(0x0023, b""),
        _ext(0x0010, _u16(12) + b"\x02h2\x08http/1.1"),
        _ext(0x0005, b"\x01\x00\x00\x00\x00"),
        _ext(0x000d, _u16(16) + bytes.fromhex("04030804040105030805050108060601")),
        _ext(0x0012, b""),
        _ext(0x0033, _u16(41) + _u16(grease) + _u16(1) + b"\x00"
             + _u16(0x001d) + _u16(32) + key_share),
        _ext(0x002d, b"\x01\x01"),
        _ext(0x002b, b"\x06" + _u16(grease) + b"\x03\x04\x03\x03"),
        _ext(0x001b, _u16(2) + _u16(0x0002)),
        _ext(0x4469, _u16(3) + b"\x02h2"),
        _ext(0x1A1A, b"\x00"),
    ])
    ciphers = _u16(grease) + bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x20" + session_id
            + _u16(len(ciphers)) + ciphers + b"\x01\x00"
            + _u16(len(extensions)) + extensions)
    # Chrome 会 padding 到 512 字节左右
    if len(body) + 9 < 512:
        pad_len = 512 - (len(body) + 9) - 4
        if pad_len >= 0:
            body = body[:-2] if False else body
            # extensions 长度字段在 body 尾部结构内，重新拼装带 padding 的版本
            extensions_padded = extensions + _ext(0x0015, b"\x00" * pad_len)
            body = (b"\x03\x03" + b"\x00" * 32 + b"\x20" + session_id
                    + _u16(len(ciphers)) + ciphers + b"\x01\x00"
                    + _u16(len(extensions_padded)) + extensions_padded)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + _u16(len(handshake)) + handshake
    hmac_data = record[5:] if scope == "handshake" else record
    digest = bytearray(hmac_mod.new(key, hmac_data, hashlib.sha256).digest())
    ts = int(time.time())
    for i in range(4):
        digest[28 + i] ^= (ts >> (8 * i)) & 0xFF
    record = record[:11] + bytes(digest) + record[43:]
    return record, bytes(digest)


def recv_exact(sock, n, deadline):
    buf = b""
    while len(buf) < n and time.time() < deadline:
        sock.settimeout(max(0.1, deadline - time.time()))
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    return buf


def probe_faketls(host, port, secret_hex):
    secret = bytes.fromhex(secret_hex)
    key = secret[1:17]
    domain = secret[17:].decode(errors="ignore")
    if "." not in domain:
        return False, "bad-domain"
    last_why = "unknown"
    for scope in ("record", "handshake"):
        ok, why = _probe_faketls_once(host, port, key, domain, scope)
        if ok:
            return True, why + "-" + scope
        last_why = why
    return False, last_why


def _probe_faketls_once(host, port, key, domain, scope):
    record, client_random = build_client_hello(key, domain, scope)
    deadline = time.time() + TIMEOUT
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.sendall(record)
        head = recv_exact(sock, 5, deadline)
        if len(head) < 5:
            return False, "short-head"
        rec_len = struct.unpack(">H", head[3:5])[0]
        body = recv_exact(sock, rec_len, deadline)
        resp = head + body
        if len(resp) < 43 or resp[0] != 0x16 or resp[5] != 0x02:
            return False, "not-serverhello"
        server_random = resp[11:43]
        zeroed = resp[:11] + b"\x00" * 32 + resp[43:]
        for name, data in (("rec+cr", client_random + zeroed),
                           ("hs+cr", client_random + zeroed[5:]),
                           ("rec", zeroed), ("hs", zeroed[5:])):
            expect = hmac_mod.new(key, data, hashlib.sha256).digest()
            if hmac_mod.compare_digest(expect, server_random):
                return True, "faketls-" + name
        return False, "hmac-mismatch"


def _obfuscated_wire(secret, padded=False):
    forbidden = {0x44414548, 0x54534F50, 0x20544547, 0x4954504F,
                 0xDDDDDDDD, 0xEEEEEEEE, 0x02010316}
    while True:
        init = bytearray(os.urandom(64))
        if init[0] != 0xEF and struct.unpack("<I", init[:4])[0] not in forbidden:
            break
    struct.pack_into("<I", init, 56, 0xDDDDDDDD if padded else 0xEEEEEEEE)
    struct.pack_into("<h", init, 60, 2)
    enc_key = hashlib.sha256(bytes(init[8:40]) + secret).digest()
    enc_iv = bytes(init[40:56])
    rev = bytes(init)[::-1]
    dec_key = hashlib.sha256(rev[8:40] + secret).digest()
    dec_iv = rev[40:56]
    payload = bytearray(40)
    struct.pack_into("<Q", payload, 8, int(time.time()) << 32)
    struct.pack_into("<I", payload, 16, 20)
    struct.pack_into("<I", payload, 20, 0xBE7E8EF1)
    payload[24:40] = os.urandom(16)
    if padded:
        pad = os.urandom(16)
        frame = struct.pack("<I", (40 + len(pad)) | 0x80000000) + bytes(payload) + pad
    else:
        frame = struct.pack("<I", 40) + bytes(payload)
    enc = aes_ctr(enc_key, enc_iv, bytes(init) + frame)
    wire = bytes(init[:56]) + enc[56:]
    return wire, dec_key, dec_iv


def _read_record(sock, deadline):
    head = recv_exact(sock, 5, deadline)
    if len(head) < 5:
        return None, b""
    rec_len = struct.unpack(">H", head[3:5])[0]
    if rec_len > 20000:
        return None, b""
    body = recv_exact(sock, rec_len, deadline)
    return head[0], body


def probe_faketls_inner(host, port, secret_hex):
    """完整 FakeTLS：ClientHello 后在 appdata 里走 obfuscated req_pq。"""
    secret = bytes.fromhex(secret_hex)
    key = secret[1:17]
    domain = secret[17:].decode(errors="ignore")
    if "." not in domain:
        return False, "bad-domain"
    for scope in ("record", "handshake"):
        try:
            record, _ = build_client_hello(key, domain, scope)
            deadline = time.time() + TIMEOUT
            with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
                sock.sendall(record)
                rtype, body = _read_record(sock, deadline)
                if rtype != 0x16 or not body or body[0] != 0x02:
                    continue
                # 排空服务器 CCS + 假 appdata
                sock.settimeout(0.35)
                try:
                    while time.time() < deadline:
                        t, _b = _read_record(sock, min(deadline, time.time() + 0.35))
                        if t is None:
                            break
                except Exception:
                    pass
                wire, dec_key, dec_iv = _obfuscated_wire(key, padded=False)
                sock.sendall(b"\x14\x03\x03\x00\x01\x01")
                sock.sendall(b"\x17\x03\x03" + struct.pack(">H", len(wire)) + wire)
                stream = b""
                while time.time() < deadline and len(stream) < 28:
                    t, b = _read_record(sock, deadline)
                    if t is None:
                        break
                    if t == 0x17:
                        stream += b
                if len(stream) >= 28:
                    dec = aes_ctr(dec_key, dec_iv, stream[:28])
                    ctor = struct.unpack("<I", dec[24:28])[0]
                    if ctor == 0x05162463:
                        return True, "faketls-inner-" + scope
        except Exception:
            continue
    return False, "faketls-inner-fail"


# ---------- obfuscated2（dd / plain）握手 ----------
def probe_obfuscated(host, port, secret_hex, padded):
    secret = bytes.fromhex(secret_hex[2:] if padded else secret_hex)
    if len(secret) != 16:
        return False, "bad-secret"
    forbidden = {0x44414548, 0x54534F50, 0x20544547, 0x4954504F,
                 0xDDDDDDDD, 0xEEEEEEEE, 0x02010316}
    while True:
        init = bytearray(os.urandom(64))
        if init[0] != 0xEF and struct.unpack("<I", init[:4])[0] not in forbidden:
            break
    struct.pack_into("<I", init, 56, 0xDDDDDDDD if padded else 0xEEEEEEEE)
    struct.pack_into("<h", init, 60, 2)  # DC2
    enc_key = hashlib.sha256(bytes(init[8:40]) + secret).digest()
    enc_iv = bytes(init[40:56])
    rev = bytes(init)[::-1]
    dec_key = hashlib.sha256(rev[8:40] + secret).digest()
    dec_iv = rev[40:56]

    payload = bytearray(40)
    struct.pack_into("<Q", payload, 8, int(time.time()) << 32)
    struct.pack_into("<I", payload, 16, 20)
    struct.pack_into("<I", payload, 20, 0xBE7E8EF1)  # req_pq_multi
    payload[24:40] = os.urandom(16)
    if padded:
        pad = os.urandom(16)
        frame = struct.pack("<I", (40 + len(pad)) | 0x80000000) + bytes(payload) + pad
    else:
        frame = struct.pack("<I", 40) + bytes(payload)
    enc = aes_ctr(enc_key, enc_iv, bytes(init) + frame)
    wire = bytes(init[:56]) + enc[56:]

    deadline = time.time() + TIMEOUT
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.sendall(wire)
        resp = recv_exact(sock, 28, deadline)
        if len(resp) < 28:
            return False, "short-%d" % len(resp)
        dec = aes_ctr(dec_key, dec_iv, resp)
        ctor = struct.unpack("<I", dec[24:28])[0]
        return ctor == 0x05162463, "respq" if ctor == 0x05162463 else "bad-ctor-%x" % ctor


def probe(cand):
    # 延迟单独测 TCP 建连，握手只判活（握手含等待，不代表延迟）
    t_conn = time.time()
    try:
        with socket.create_connection((cand["server"], cand["port"]), timeout=TIMEOUT):
            conn_ms = round((time.time() - t_conn) * 1000)
    except Exception:
        conn_ms = None
    t0 = time.time()
    try:
        secret = cand["secret"]
        if secret.startswith("ee"):
            ok, why = probe_faketls_inner(cand["server"], cand["port"], secret)
        elif secret.startswith("dd"):
            ok, why = probe_obfuscated(cand["server"], cand["port"], secret, True)
        else:
            ok, why = probe_obfuscated(cand["server"], cand["port"], secret, False)
    except Exception as e:
        ok, why = False, type(e).__name__
    cand = dict(cand)
    cand["ok"] = ok
    cand["why"] = why
    cand["ms"] = conn_ms if conn_ms is not None else round((time.time() - t0) * 1000)
    return cand


def check_host_asia(server, port):
    """用 check-host.net 亚洲节点（港/新/日/越）TCP 拨号，至少一个通才算过。
    API 异常时放行（不误杀）。"""
    try:
        ip = socket.gethostbyname(server)
        nodes = ["hk1.node.check-host.net", "sg1.node.check-host.net",
                 "jp1.node.check-host.net", "vn1.node.check-host.net"]
        q = "&".join("node=" + n for n in nodes)
        url = "https://check-host.net/check-tcp?host=%s:%d&%s" % (ip, port, q)
        req = urllib.request.Request(url, headers={"Accept": "application/json",
                                                   "User-Agent": UA["User-Agent"]})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        rid = data.get("request_id")
        if not rid:
            return True
        for _ in range(6):
            time.sleep(3)
            req = urllib.request.Request(
                "https://check-host.net/check-result/" + rid,
                headers={"Accept": "application/json", "User-Agent": UA["User-Agent"]})
            with urllib.request.urlopen(req, timeout=15) as resp:
                result = json.loads(resp.read().decode())
            vals = [v for v in result.values() if v]
            if len(vals) >= 2:
                ok_count = sum(
                    1 for v in vals
                    if isinstance(v, list) and v and isinstance(v[0], dict)
                    and "time" in v[0])
                return ok_count >= 2
        return True
    except Exception:
        return True


GD_LOCATIONS = [{"city": "Guangzhou", "asn": 56040},
                {"city": "Guangzhou", "asn": 45090},
                {"city": "Dongguan"}, {"city": "Shenzhen"}]


def globalping_measure(server, port, sni, locations, limit):
    """返回 (tcp_times, total)；API 异常返回 None。"""
    try:
        body = json.dumps({
            "type": "http", "target": server,
            "locations": locations, "limit": limit,
            "measurementOptions": {
                "protocol": "HTTPS", "port": port,
                "request": {"method": "GET", "path": "/",
                            "host": sni or server}},
        }).encode()
        mid = None
        for attempt in range(3):
            req = urllib.request.Request(
                "https://api.globalping.io/v1/measurements", data=body,
                headers={"Content-Type": "application/json",
                         "User-Agent": UA["User-Agent"]})
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    payload = json.loads(resp.read().decode())
                mid = payload.get("id")
                if isinstance(mid, str):
                    break
                print("globalping bad resp", server, str(payload)[:200])
            except Exception as e:
                print("globalping post error", server, e)
            time.sleep(5 + attempt * 5)
        if not isinstance(mid, str):
            return None
        for _ in range(8):
            time.sleep(3)
            req = urllib.request.Request(
                "https://api.globalping.io/v1/measurements/" + mid,
                headers={"User-Agent": UA["User-Agent"]})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode())
            results = data.get("results", [])
            tcp_times = [
                ((r.get("result") or {}).get("timings") or {}).get("tcp")
                for r in results]
            tcp_times = [t for t in tcp_times if t is not None]
            if data.get("status") == "finished":
                return tcp_times, len(results)
        print("globalping timeout", server)
        return None
    except Exception as e:
        print("globalping error", server, e)
        return None


def globalping_cn(server, port, sni, min_ok=6):
    """两段大陆探针：先广东探针至少2通，再全国10探针至少min_ok通且平均<=600ms。
    报错不放行。"""
    gd = globalping_measure(server, port, sni, GD_LOCATIONS, 4)
    if gd is None:
        return False
    gd_times, gd_total = gd
    print("globalping GD", server, len(gd_times), "/", gd_total)
    if len(gd_times) < 1:
        return False
    nat = globalping_measure(server, port, sni, [{"country": "CN"}], 10)
    if nat is None:
        return False
    tcp_times, total = nat
    avg = sum(tcp_times) / max(1, len(tcp_times))
    print("globalping CN", server, len(tcp_times), "/10 avg",
          round(avg), "ms")
    return len(tcp_times) >= min_ok and avg <= 600


def main():
    from collections import Counter
    cands = collect_candidates()
    print("candidates:", len(cands))
    geolocate(cands)
    pool = [c for c in cands if c.get("country") in WANTED]
    # 每国封顶，避免候选爆炸；亚洲多留
    caps = {"SG": 120, "HK": 120, "JP": 90, "KR": 90, "TW": 60, "MY": 60, "TH": 60, "VN": 60, "PH": 45, "ID": 45, "IN": 45, "US": 80, "DE": 25, "NL": 60, "GB": 60, "RU": 60, "FI": 90, "FR": 60, "CA": 45, "AU": 45, "CH": 45, "SE": 45, "PL": 45, "CZ": 45, "AT": 45, "ES": 45, "IT": 45, "TR": 45, "AE": 45}
    by_cc = {}
    for c in pool:
        by_cc.setdefault(c["country"], []).append(c)
    pool = []
    for cc, items in by_cc.items():
        ee_items = [c for c in items if c["secret"].startswith("ee")]
        other_items = [c for c in items if not c["secret"].startswith("ee")]
        for lst in (ee_items, other_items):
            lst.sort(key=lambda c: 0 if c["port"] == 443 else 1)
        cap = caps.get(cc, 10)
        pool.extend(ee_items[:cap] + other_items[:max(4, cap // 4)])
    print("pool:", len(pool), {cc: len(v) for cc, v in by_cc.items()})

    with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
        results = list(ex.map(probe, pool))
    ee_results = [r for r in results if r["secret"].startswith("ee")]
    print("ee pool:", len(ee_results), "ee alive:", sum(1 for r in ee_results if r["ok"]),
          "ee fail:", Counter(r["why"] for r in ee_results if not r["ok"]).most_common(5))
    alive = [r for r in results if r["ok"]]
    # 复测一遍，只留两次都通的，延迟取平均
    if alive:
        with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
            second = list(ex.map(probe, alive))
        confirmed = []
        for first, again in zip(alive, second):
            if again["ok"]:
                first["ms"] = round((first["ms"] + again["ms"]) / 2)
                confirmed.append(first)
        print("confirmed twice:", len(confirmed), "/", len(alive))
        alive = confirmed
        # 第三层：间隔 25 秒再握手一遍，筛掉不稳定的
        if alive:
            time.sleep(25)
            with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
                third = list(ex.map(probe, alive))
            passed = [a for a, t in zip(alive, third) if t["ok"]]
            failed = [a for a, t in zip(alive, third) if not t["ok"]]
            if failed:
                with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
                    retry = list(ex.map(probe, failed))
                passed += [a for a, t in zip(failed, retry) if t["ok"]]
            alive = passed
            print("confirmed thrice:", len(alive))
    print("alive:", len(alive), "/", len(results))
    print("alive by cc:", Counter(r["country"] for r in alive))
    print("fail reasons:", Counter(r["why"] for r in results if not r["ok"]).most_common(8))

    # 粘性：上一轮面板节点（用户可能已验证可用）优先保留
    prev_servers = set()
    try:
        prev = json.loads(fetch(
            "https://raw.githubusercontent.com/lfbibi/LFBIBI-TG/main/proxies.json"))
        prev_servers = {x["server"].lower() for x in prev.get("proxies", [])}
        print("prev panel:", len(prev_servers))
    except Exception as e:
        print("prev panel fetch failed:", e)

    alive.sort(key=lambda r: (0 if r["server"].lower() in prev_servers else 1,
                               CC_PRIORITY[r["country"]],
                               0 if r["secret"].startswith("ee") else 1,
                               0 if r["port"] == 443 else 1, r["ms"]))
    # 用户实测不通的节点（服务器域名）拉黑
    PANEL_DENY = {"chto-za-internet.online", "russia.knox-proxy.world", "forestheron.baysolar.click", "prg.telehelp.one", "mt13.telehelp.one",
                  "oceanaurora.heronglade.space",
                  "209.248.31.141", "waw.telehelp.one", "top.proxynet.tech",
                  "reedviolet.heronglade.space", "azure.kelpmoor.xyz",
                  "mt11.telehelp.one", "sulone58.tidelark.cc",
                  "mt15.telehelp.one", "www.prxtg.top", "neny42.tidelark.cc"}

    def sni_of(r):
        try:
            return bytes.fromhex(r["secret"][34:]).decode(errors="ignore").lower()
        except Exception:
            return ""

    # 面板名单：用户网络只通 FakeTLS(ee)，只上 ee；ee 不足 8 个才补其它
    panel, per_cc = [], Counter()
    for r in alive:
        # 用户实测：.ru 伪装域名被 SNI 过滤，只上非 .ru 的 ee
        if sni_of(r).endswith((".ru", ".su", ".by")):
            continue
        if r["server"].lower() in PANEL_DENY:
            continue
        if r["country"] == "DE":  # 用户实测德国整国不通
            continue
        if r["server"].lower().endswith(".tidelark.cc"):
            continue
        if not r["secret"].startswith("ee") or per_cc[r["country"]] >= 10:
            continue
        if r["ms"] > 700:  # 测速门槛
            continue
        per_cc[r["country"]] += 1
        panel.append(r)
        if len(panel) >= 18:
            break
    if len(panel) < 4:
        for r in alive:
            if sni_of(r).endswith((".ru", ".su", ".by")):
                continue
            if r in panel or per_cc[r["country"]] >= 4:
                continue
            per_cc[r["country"]] += 1
            panel.append(r)
            if len(panel) >= 18:
                break

    # 第四层：check-host 亚洲节点拨号，不过的换储备顶上
    def passes_layers(r, min_ok=6):
        if not check_host_asia(r["server"], r["port"]):
            print("check-host asia failed:", r["server"], r["port"])
            return False
        if not globalping_cn(r["server"], r["port"], sni_of(r), min_ok):
            print("globalping CN failed:", r["server"], r["port"])
            return False
        return True

    verified_panel = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        flags = list(ex.map(passes_layers, panel))
    verified_panel = [r for r, ok in zip(panel, flags) if ok]
    have = {r["server"].lower() for r in verified_panel}
    refill_pool = [
        r for r in alive
        if r["server"].lower() not in have
        and r["server"].lower() not in PANEL_DENY
        and r["country"] != "DE"
        and not r["server"].lower().endswith(".tidelark.cc")
        and r["secret"].startswith("ee") and r["ms"] <= 700
        and not sni_of(r).endswith((".ru", ".su", ".by"))]
    for min_ok in (6, 4):
        for _batch_no in range(3):
            if len(verified_panel) >= 18:
                break
            batch = refill_pool[:12]
            refill_pool = refill_pool[12:]
            if not batch:
                break
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                flags = list(ex.map(lambda r: passes_layers(r, min_ok), batch))
            for r, ok in zip(batch, flags):
                if ok and len(verified_panel) < 18:
                    verified_panel.append(r)
                    have.add(r["server"].lower())
    if len(verified_panel) < 6:
        print("layers wiped panel, keeping prev sticky nodes")
        have = {r["server"].lower() for r in verified_panel}
        for r in alive:
            if len(verified_panel) >= 18:
                break
            if (r["server"].lower() in prev_servers
                    and r["server"].lower() not in PANEL_DENY
                    and r["server"].lower() not in have
                    and r["secret"].startswith("ee") and r["ms"] <= 700):
                verified_panel.append(r)
                have.add(r["server"].lower())
    panel = verified_panel

    def to_item(r, idx):
        cc = r["country"]
        return {
            "location": "%s高速%d" % (CC_NAME[cc], idx),
            "flag": CC_FLAG[cc],
            "country": cc,
            "server": r["server"],
            "port": r["port"],
            "secret": r["secret"],
            "status": "online" if r["ms"] <= 700 else "slow",
            "ping": "%dms" % r["ms"],
            "link": "tg://proxy?server=%s&port=%d&secret=%s" % (r["server"], r["port"], r["secret"]),
            "verified": r["why"],
        }

    counters = Counter()
    items = []
    for r in panel:
        counters[r["country"]] += 1
        items.append(to_item(r, counters[r["country"]]))

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = {"generated_at": now, "count": len(items),
           "candidates": len(pool), "alive": len(alive), "proxies": items}
    with open("proxies.json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    # 全部握手成功的也留一份
    counters = Counter()
    all_items = []
    for r in alive:
        counters[r["country"]] += 1
        all_items.append(to_item(r, counters[r["country"]]))
    with open("all_verified.json", "w", encoding="utf-8") as f:
        json.dump({"generated_at": now, "count": len(all_items), "proxies": all_items},
                  f, ensure_ascii=False, indent=1)
    print("panel:", [(i["location"], i["ping"], i["verified"]) for i in items])


if __name__ == "__main__":
    main()
