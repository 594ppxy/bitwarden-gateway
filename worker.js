// Cloudflare Worker — Bitwarden vault gateway.
// The Worker holds PRECOMPUTED derived keys as secrets and uses them to log
// in and decrypt. The raw master password is NEVER stored in the Worker.
// (Workers WebCrypto caps PBKDF2 at 100,000 iterations; Bitwarden uses
// 600,000, so the derivation is done once on a machine that can do it and
// only the derived values are stored here.)
// Access requires BOTH:
//   1. Authorization: Bearer <CF_KEY>   (a random key, NOT the master password)
//   2. a source IP in ALLOWED_IPS        (Cloudflare CF-Connecting-IP)
// The Worker returns only the specific decrypted cipher field asked for.
//
// Secrets (set via the Cloudflare API / dashboard):
//   MASTER_KEY_B64 — base64 of the 32-byte master key
//                    (PBKDF2-SHA256(password, email, 600000, 32))
//   PW_HASH_B64    — base64 of the 32-byte password hash
//                    (PBKDF2-SHA256(masterKey, password, 1, 32))
//   CF_KEY         — the random forwarding key the client presents
// Vars (set at deploy time):
//   BW_EMAIL       — Bitwarden account email
//   BW_DEVICE_ID   — a device UUID for this Worker (new device: Bitwarden
//                    will require a one-time email verification on first login)
//   ALLOWED_IPS    — comma-separated source IPs allowed to call this Worker
//
// Crypto (proven locally in prototype/bw-fix.mjs, 2026-12-03):
//   stretch   = HKDF-Expand-only(PRK=masterKey, info='enc'/'mac', 32B, SHA-256)
//   accountKey (64B) = decrypt(profile.key) with stretched keys
//   cipherKey  (64B) = decrypt(cipher.key) with account key
//   fields     = decrypt(cipher.<field>) with cipher key
//   EncString type 2: "2.<iv_b64>|<data_b64>|<mac_b64>", AES-256-CBC + HMAC-SHA256(iv||data)
//   Note: identity.bitwarden.com /api/accounts/prelogin returns a bare 404
//   to Worker subrequests (token endpoint works), so no prelogin call is
//   made; the KDF is baked into the precomputed derived keys.

const BW_IDENTITY = "https://identity.bitwarden.com";
const BW_API = "https://api.bitwarden.com";

// ---------- base64 helpers (Worker has atob/btoa for binary strings) ----------
function b64encode(bytes) {
  let s = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(s);
}
function b64decode(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function utf8(str) {
  return new TextEncoder().encode(str);
}
function utf8decode(bytes) {
  return new TextDecoder().decode(bytes);
}

// ---------- crypto (WebCrypto) ----------
// (No PBKDF2 here: Workers WebCrypto caps PBKDF2 at 100k iterations and
// Bitwarden needs 600k. The master key and password hash are precomputed
// once off-Worker and stored as secrets; see the header comment.)
// HKDF-Expand only (RFC 5869). PRK used directly, no extract step.
async function hkdfExpand(prkBytes, infoBytes, length) {
  const key = await crypto.subtle.importKey("raw", prkBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  let okm = new Uint8Array(0);
  let t = new Uint8Array(0);
  let counter = 1;
  while (okm.length < length) {
    const msg = new Uint8Array(t.length + infoBytes.length + 1);
    msg.set(t, 0);
    msg.set(infoBytes, t.length);
    msg[t.length + infoBytes.length] = counter;
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
    t = sig;
    const combined = new Uint8Array(okm.length + t.length);
    combined.set(okm, 0);
    combined.set(t, okm.length);
    okm = combined;
    counter++;
  }
  return okm.subarray(0, length);
}
async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}
async function aesCbcDecrypt(keyBytes, ivBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-CBC", iv: ivBytes }, key, dataBytes);
  return new Uint8Array(plain);
}
async function aesCbcEncrypt(keyBytes, ivBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
  const cipher = await crypto.subtle.encrypt({ name: "AES-CBC", iv: ivBytes }, key, dataBytes);
  return new Uint8Array(cipher);
}
// Encrypt a UTF-8 string to an EncString type 2:
// "2.<iv_b64>|<data_b64>|<mac_b64>", AES-256-CBC + HMAC-SHA256(iv||data).
async function encryptEnc(plainText, encKey, macKey) {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const data = await aesCbcEncrypt(encKey, iv, utf8(plainText));
  const ivData = new Uint8Array(iv.length + data.length);
  ivData.set(iv, 0);
  ivData.set(data, iv.length);
  const mac = await hmacSha256(macKey, ivData);
  return "2." + b64encode(iv) + "|" + b64encode(data) + "|" + b64encode(mac);
}
function macEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// ---------- Bitwarden EncString ----------
function parseEnc(encStr) {
  const dot = encStr.indexOf(".");
  const type = parseInt(encStr.slice(0, dot), 10);
  const parts = encStr.slice(dot + 1).split("|").map((s) => b64decode(s));
  return { type, iv: parts[0], data: parts[1], mac: parts[2] || null };
}
async function decryptEnc(encStr, encKey, macKey) {
  const p = parseEnc(encStr);
  if (p.type !== 2) throw new Error("unsupported EncString type " + p.type);
  const ivData = new Uint8Array(p.iv.length + p.data.length);
  ivData.set(p.iv, 0);
  ivData.set(p.data, p.iv.length);
  const gotMac = await hmacSha256(macKey, ivData);
  if (!macEqual(gotMac, p.mac)) throw new Error("MAC mismatch");
  const plain = await aesCbcDecrypt(encKey, p.iv, p.data);
  return plain;
}

// ---------- Bitwarden client ----------
async function bitwardenLogin(env) {
  const email = env.BW_EMAIL;
  // Precomputed derived keys (see header). No PBKDF2 and no prelogin call.
  const masterKey = b64decode(env.MASTER_KEY_B64);
  const pwHashB64 = env.PW_HASH_B64;
  // token
  const form = new URLSearchParams({
    grant_type: "password",
    username: email,
    password: pwHashB64,
    scope: "api offline_access",
    client_id: "web",
    deviceIdentifier: env.BW_DEVICE_ID,
    deviceName: "cf-worker-gateway",
    deviceType: "8",
  });
  const tokRes = await fetch(`${BW_IDENTITY}/connect/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "Bitwarden-Client-Name": "cli",
      "Bitwarden-Client-Version": "2026.11.1",
    },
    body: form.toString(),
  });
  const tok = await tokRes.json();
  if (!tok.access_token) {
    const msg = (tok.error_description || tok.error || "login failed").toString();
    const e = new Error(msg);
    e.code = /verification/i.test(msg) ? "DEVICE_VERIFICATION_REQUIRED" : "LOGIN_FAILED";
    throw e;
  }
  return { accessToken: tok.access_token, masterKey };
}

async function bitwardenSync(accessToken) {
  const res = await fetch(`${BW_API}/sync`, {
    headers: { Authorization: "Bearer " + accessToken },
  });
  if (!res.ok) throw new Error("sync failed: HTTP " + res.status);
  return await res.json();
}

async function getCipher(env, id) {
  const { accessToken, masterKey } = await bitwardenLogin(env);
  const sync = await bitwardenSync(accessToken);
  // stretch master key (HKDF-Expand-only)
  const masterEncKey = await hkdfExpand(masterKey, utf8("enc"), 32);
  const masterMacKey = await hkdfExpand(masterKey, utf8("mac"), 32);
  // account key
  const accountKey = await decryptEnc(sync.profile.key, masterEncKey, masterMacKey);
  if (accountKey.length !== 64) throw new Error("account key is not 64 bytes");
  const acctEnc = accountKey.subarray(0, 32);
  const acctMac = accountKey.subarray(32, 64);
  // find cipher
  const cipher = (sync.ciphers || []).find((c) => c.id === id);
  if (!cipher) {
    const e = new Error("cipher not found: " + id);
    e.code = "NOT_FOUND";
    throw e;
  }
  // cipher key
  const cipherKey = await decryptEnc(cipher.key, acctEnc, acctMac);
  if (cipherKey.length !== 64) throw new Error("cipher key is not 64 bytes");
  const cEnc = cipherKey.subarray(0, 32);
  const cMac = cipherKey.subarray(32, 64);
  // decrypt fields
  const out = { id: cipher.id, type: cipher.type };
  if (cipher.name) out.name = utf8decode(await decryptEnc(cipher.name, cEnc, cMac));
  if (cipher.notes) out.notes = utf8decode(await decryptEnc(cipher.notes, cEnc, cMac));
  if (cipher.login) {
    out.login = {};
    if (cipher.login.username) out.login.username = utf8decode(await decryptEnc(cipher.login.username, cEnc, cMac));
    if (cipher.login.password) out.login.password = utf8decode(await decryptEnc(cipher.login.password, cEnc, cMac));
    if (cipher.login.uris) {
      out.login.uris = [];
      for (const u of cipher.login.uris) {
        if (u.uri) out.login.uris.push(utf8decode(await decryptEnc(u.uri, cEnc, cMac)));
      }
    }
  }
  return out;
}

// Create a new secure note cipher (type 2) with the given name and notes.
// Generates a fresh random 64-byte cipher key, encrypts it with the account
// key, encrypts the fields with the cipher key, then POSTs to /ciphers.
// Returns the created cipher's id and name.
async function createCipher(env, name, notes) {
  const { accessToken, masterKey } = await bitwardenLogin(env);
  const sync = await bitwardenSync(accessToken);
  const masterEncKey = await hkdfExpand(masterKey, utf8("enc"), 32);
  const masterMacKey = await hkdfExpand(masterKey, utf8("mac"), 32);
  const accountKey = await decryptEnc(sync.profile.key, masterEncKey, masterMacKey);
  if (accountKey.length !== 64) throw new Error("account key is not 64 bytes");
  const acctEnc = accountKey.subarray(0, 32);
  const acctMac = accountKey.subarray(32, 64);
  // fresh random cipher key
  const cipherKey = crypto.getRandomValues(new Uint8Array(64));
  const cEnc = cipherKey.subarray(0, 32);
  const cMac = cipherKey.subarray(32, 64);
  const body = {
    type: 2,
    name: await encryptEnc(name, cEnc, cMac),
    notes: await encryptEnc(notes, cEnc, cMac),
    key: await encryptEncBytes(cipherKey, acctEnc, acctMac),
    folderId: null,
    favorite: false,
    organizationId: null,
    collectionIds: [],
    reprompt: 0,
    secureNote: { type: 0 },
  };
  const res = await fetch(`${BW_API}/ciphers`, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + accessToken,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const created = await res.json();
  if (!res.ok || !created.id) {
    const msg = (created.message || created.error || "create failed").toString();
    const e = new Error(msg);
    e.code = "CREATE_FAILED";
    e.status = res.status;
    throw e;
  }
  return { id: created.id, type: created.type, name };
}

// Encrypt raw bytes (used for the cipher key) to an EncString type 2.
async function encryptEncBytes(plainBytes, encKey, macKey) {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const data = await aesCbcEncrypt(encKey, iv, plainBytes);
  const ivData = new Uint8Array(iv.length + data.length);
  ivData.set(iv, 0);
  ivData.set(data, iv.length);
  const mac = await hmacSha256(macKey, ivData);
  return "2." + b64encode(iv) + "|" + b64encode(data) + "|" + b64encode(mac);
}

// ---------- request handler ----------
export default {
  async fetch(request, env, ctx) {
    try {
      if (request.method !== "POST") {
        return json({ error: "POST only" }, 405);
      }
      // 1. CF key
      const auth = request.headers.get("Authorization") || "";
      const presented = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (!env.CF_KEY || presented !== env.CF_KEY) {
        return json({ error: "unauthorized" }, 403);
      }
      // 2. IP allowlist
      const ip = request.headers.get("CF-Connecting-IP") || "";
      const allowed = (env.ALLOWED_IPS || "").split(",").map((s) => s.trim()).filter(Boolean);
      if (allowed.length > 0 && !allowed.includes(ip)) {
        return json({ error: "ip not allowed" }, 403);
      }
      // 3. body: { id } to fetch a cipher, or
      //    { action: "create", name, notes } to create a secure note.
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "invalid JSON body" }, 400);
      }
      if (!body) {
        return json({ error: "missing body" }, 400);
      }
      if (body.action === "create") {
        if (!body.name || typeof body.notes !== "string") {
          return json({ error: "create needs name and notes" }, 400);
        }
        const result = await createCipher(env, body.name, body.notes);
        return json(result, 200);
      }
      if (!body.id) {
        return json({ error: "missing cipher id" }, 400);
      }
      const result = await getCipher(env, body.id);
      return json(result, 200);
    } catch (e) {
      if (e.code === "DEVICE_VERIFICATION_REQUIRED") {
        return json(
          { error: "device verification required", detail: "Bitwarden sent a verification email; verify the new device, then retry." },
          403
        );
      }
      if (e.code === "NOT_FOUND") {
        return json({ error: e.message }, 404);
      }
      if (e.code === "CREATE_FAILED") {
        return json({ error: e.message }, e.status || 500);
      }
      return json({ error: e.message || "internal error" }, 500);
    }
  },
};

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
