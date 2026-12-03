#!/usr/bin/env python3
"""Extract Chrome cookies for given domains into a Netscape cookie jar.

Chrome on Linux stores cookies AES-CBC encrypted with a key derived from a
libsecret ("v11") password: PBKDF2-HMAC-SHA1(password, b'saltysalt', 1, 16).
The keyring password is fetched with `secret-tool`. Plaintext begins with a
32-byte SHA256(host_key) digest we strip. Writes cookie jar to argv[1].
"""
import sqlite3, shutil, sys, os, subprocess, hashlib

def chrome_password():
    # Attribute used by Chrome: 'application'=chrome, schema chrome_libsecret_...
    for args in (
        ["secret-tool", "lookup", "application", "chrome"],
        ["secret-tool", "lookup", "xdg:schema", "chrome_libsecret_os_crypt_password_v2", "application", "chrome"],
    ):
        try:
            out = subprocess.run(args, capture_output=True, text=True, timeout=10)
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.rstrip("\n")
        except Exception:
            pass
    return None

def derive_key(password: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password, b"saltysalt", 1, 16)

def decrypt(enc: bytes, key: bytes, host: str):
    if enc[:3] not in (b"v10", b"v11"):
        return enc.decode("utf-8", "replace")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    dec = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).decryptor()
    pt = dec.update(enc[3:]) + dec.finalize()
    pad = pt[-1]
    pt = pt[:-pad]
    # Newer Chrome prefixes the plaintext with SHA256(host_key).
    if len(pt) >= 32 and pt[:32] == hashlib.sha256(host.encode()).digest():
        pt = pt[32:]
    elif len(pt) > 32:
        pt = pt[32:]  # fall back: drop presumed digest
    return pt.decode("utf-8", "replace")

def main():
    jar_path = sys.argv[1]
    domains = sys.argv[2:] or ["carrefoursolucoes.com.br"]
    src = os.path.expanduser("~/.config/google-chrome/Default/Cookies")
    tmp = "/tmp/_ccookies.db"
    shutil.copy2(src, tmp)
    pw = chrome_password()
    key = derive_key(pw.encode()) if pw else derive_key(b"peanuts")
    con = sqlite3.connect(tmp)
    cur = con.cursor()
    cur.execute("select host_key,name,encrypted_value,value,is_secure,path,expires_utc "
                "from cookies")
    lines = ["# Netscape HTTP Cookie File"]
    n = 0
    for host, name, enc, plain, secure, path, exp in cur.fetchall():
        if not any(d in host for d in domains):
            continue
        try:
            val = plain if plain else decrypt(bytes(enc), key, host)
        except Exception:
            continue
        if not val:
            continue
        # netscape expiry: 0 = session; else unix seconds (chrome uses 1601 epoch, microseconds)
        exp_s = 0
        if exp:
            exp_s = int(exp / 1_000_000 - 11_644_473_600)
            if exp_s < 0:
                exp_s = 0
        flag = "TRUE" if host.startswith(".") else "FALSE"
        secure_s = "TRUE" if secure else "FALSE"
        lines.append("\t".join([host, flag, path or "/", secure_s, str(exp_s), name, val]))
        n += 1
    con.close()
    with open(jar_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"keyring={'yes' if pw else 'peanuts-fallback'} cookies={n} -> {jar_path}")
    for host, name in [(l.split('\t')[0], l.split('\t')[5]) for l in lines[1:]]:
        print("  ", host, name)

if __name__ == "__main__":
    main()
