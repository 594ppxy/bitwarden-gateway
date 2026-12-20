# bitwarden-gateway

A Cloudflare Worker that acts as a **least-privilege gateway to your
Bitwarden vault** for automation tools and AI agents.

Your tool never sees the master password. It presents a random bearer key;
the Worker logs in to Bitwarden, decrypts, and returns **only the one
cipher you asked for** — or creates a secure note for you.

## Why

- Giving an agent/script your master password is all-or-nothing.
- Bitwarden's official CLI needs an unlocked session on the machine.
- Cloudflare Workers WebCrypto caps PBKDF2 at 100k iterations, while
  Bitwarden stretches the master password at 600k — so the Worker cannot
  derive keys from the password itself. This project derives the master
  key + password hash **once, locally** (`derive.py`) and stores only those
  derived values as Worker secrets. The raw master password never enters
  the Worker.

## Security model

| Layer | What it does |
|---|---|
| Bearer key (`CF_KEY`) | Long random key your client presents. Rotatable without touching the vault. |
| IP allowlist (`ALLOWED_IPS`) | Optional; restrict callers by source IP. |
| Derived-key secrets | Worker stores `MASTER_KEY_B64` / `PW_HASH_B64`, never the master password. |
| Scoped responses | Returns only the requested cipher (or creates one note). No list/search endpoint. |

Honest caveat: whoever holds the bearer key + an allowed IP can read any
cipher by ID and create notes. Treat the key like a password, restrict IPs
where you can, and rotate the key if it leaks. Changing your Bitwarden
master password invalidates the derived values — re-run `derive.py`.

## API

All requests are `POST` with `Authorization: Bearer <CF_KEY>`.

Fetch and decrypt one cipher by ID:

```bash
curl -X POST https://bitwarden-gateway.<you>.workers.dev \
  -H "Authorization: Bearer $CF_KEY" \
  -H "Content-Type: application/json" \
  -d '{"id": "<cipher-id>"}'
```

Create a secure note:

```bash
curl -X POST https://bitwarden-gateway.<you>.workers.dev \
  -H "Authorization: Bearer $CF_KEY" \
  -H "Content-Type: application/json" \
  -d '{"action": "create", "name": "my note", "notes": "secret text"}'
```

## Setup

1. Copy `wrangler.example.toml` to `wrangler.toml`; set `BW_EMAIL` and a
   fresh `BW_DEVICE_ID` UUID. Optionally set `ALLOWED_IPS`.
2. `wrangler deploy`
3. Derive and store the keys (prompts for the master password locally):
   ```bash
   BW_EMAIL=you@example.com python3 derive.py
   ```
4. Set the bearer key: `wrangler secret put CF_KEY` (use a long random value).
5. First call: Bitwarden treats the Worker as a new device and emails you a
   verification link/code. Verify it, then retry.

## How it works

- Login: password grant to `identity.bitwarden.com` using the precomputed
  password hash (no prelogin call — it 404s to Worker subrequests).
- Key stretch: HKDF-Expand only (PRK = master key, info `enc`/`mac`),
  matching Bitwarden's client.
- Decryption: EncString type 2 (`2.<iv>|<data>|<mac>`), AES-256-CBC +
  HMAC-SHA256, account key → cipher key → fields.
- Create: generates a cipher key, encrypts name/notes, posts to `/ciphers`.

## License

MITNC-1.0 (MIT + NO CLAUDE) — see LICENSE
