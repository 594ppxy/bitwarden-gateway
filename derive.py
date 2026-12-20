#!/usr/bin/env python3
"""Derive Bitwarden masterKey + pwHash locally and push them to the Worker
as secrets via wrangler.

Why: Bitwarden stretches the master password with PBKDF2-SHA256 at 600k
iterations, but Cloudflare Workers WebCrypto caps PBKDF2 at 100k. So the
derivation happens here, once; the Worker only stores the derived values
and never sees the raw master password.

Usage:  BW_EMAIL=you@example.com python3 derive.py
The master password is read with getpass (not echoed, not stored).
"""
import base64
import getpass
import hashlib
import os
import subprocess
import sys


def put_secret(name, value):
    proc = subprocess.run(
        ["wrangler", "secret", "put", name],
        input=value, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        print(f"wrangler secret put {name} failed:\n{proc.stderr[-800:]}", file=sys.stderr)
        sys.exit(1)
    print(f"secret {name} set")


def main():
    email = os.environ.get("BW_EMAIL", "").strip().lower()
    if not email:
        sys.exit("set BW_EMAIL=you@example.com first")
    password = getpass.getpass("Bitwarden master password: ")
    if not password:
        sys.exit("empty password; refusing")
    master_key = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), email.encode(), 600_000, 32)
    pw_hash = hashlib.pbkdf2_hmac(
        "sha256", master_key, password.encode(), 1, 32)
    put_secret("MASTER_KEY_B64", base64.b64encode(master_key).decode())
    put_secret("PW_HASH_B64", base64.b64encode(pw_hash).decode())
    print("done — now set CF_KEY:  wrangler secret put CF_KEY")


if __name__ == "__main__":
    main()
