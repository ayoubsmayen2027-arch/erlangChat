// Cryptographie côté client : WebCrypto natif (aucune bibliothèque). Module utilisable navigateur + Node.
// - RSA-OAEP (SHA-256) : enveloppes vers le serveur + chiffrement de bout en bout entre utilisateurs
// - AES-256-GCM        : chiffrement des données (hybride)
// - PBKDF2-SHA256      : le mot de passe ne quitte jamais le navigateur (dérivation de 2 secrets distincts)

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = () => globalThis.crypto.subtle;
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

export const KDF_ITERATIONS = 210000;
const RSA = { name: "RSA-OAEP", hash: "SHA-256" };

export const b64u = {
  enc(buf) {
    let s = "";
    for (const x of new Uint8Array(buf)) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    const s = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  },
};

/* ---------- clés RSA ---------- */
export const importPublic = ({ n, e }) =>
  subtle().importKey("jwk", { kty: "RSA", n, e, alg: "RSA-OAEP-256", ext: true }, RSA, false, ["encrypt"]);

export const importPrivate = (jwk) => subtle().importKey("jwk", jwk, RSA, false, ["decrypt"]);

export async function generateUserKeys() {
  const kp = await subtle().generateKey(
    { ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true, ["encrypt", "decrypt"]);
  const priv = await subtle().exportKey("jwk", kp.privateKey);
  const pub = await subtle().exportKey("jwk", kp.publicKey);
  return { pub: { n: pub.n, e: pub.e }, priv };
}

export async function fingerprint(n) {
  const h = await subtle().digest("SHA-256", b64u.dec(n));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

/* ---------- mot de passe -> 2 secrets indépendants ---------- */
// authSecret : envoyé (scellé) au serveur ; wrapKey : ne quitte jamais le navigateur.
export async function deriveSecrets(username, password) {
  const base = await subtle().importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await subtle().deriveBits(
    { name: "PBKDF2", salt: enc.encode("securechat:v1:" + username), iterations: KDF_ITERATIONS, hash: "SHA-256" },
    base, 512));
  return { wrapKey: bits.slice(0, 32), authSecret: b64u.enc(bits.slice(32)) };
}

/* ---------- sauvegarde de la clé privée (chiffrée par wrapKey) ---------- */
export async function wrapPrivate(privJwk, wrapKey, username) {
  const key = await subtle().importKey("raw", wrapKey, "AES-GCM", false, ["encrypt"]);
  const iv = rand(12);
  const ct = await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(username) },
                                    key, enc.encode(JSON.stringify(privJwk)));
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv); out.set(new Uint8Array(ct), 12);
  return b64u.enc(out);
}

export async function unwrapPrivate(blob, wrapKey, username) {
  const raw = b64u.dec(blob);
  const key = await subtle().importKey("raw", wrapKey, "AES-GCM", false, ["decrypt"]);
  const pt = await subtle().decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: enc.encode(username) },
                                    key, raw.slice(12));
  return JSON.parse(dec.decode(pt));
}

/* ---------- enveloppe vers le serveur (RSA-OAEP + AES-GCM, AAD = endpoint) ---------- */
export async function sealFor(serverKey, aad, fields) {
  const aes = await subtle().generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = rand(12);
  const plain = new URLSearchParams({ ...fields, ts: String(Date.now()), nonce: b64u.enc(rand(16)) }).toString();
  const ct = await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, aes, enc.encode(plain));
  const ek = await subtle().encrypt({ name: "RSA-OAEP" }, serverKey, await subtle().exportKey("raw", aes));
  return new URLSearchParams({ ek: b64u.enc(ek), iv: b64u.enc(iv), ct: b64u.enc(ct) }).toString();
}

/* ---------- messages chiffrés de bout en bout ---------- */
export async function encryptMessage(text, from, to, myPub, theirPub) {
  const aes = await subtle().generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = rand(12);
  const ct = await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(`${from}>${to}`) },
                                    aes, enc.encode(text));
  const raw = await subtle().exportKey("raw", aes);
  const [kTo, kFrom] = await Promise.all([importPublic(theirPub), importPublic(myPub)]);
  return {
    ek_to: b64u.enc(await subtle().encrypt({ name: "RSA-OAEP" }, kTo, raw)),
    ek_from: b64u.enc(await subtle().encrypt({ name: "RSA-OAEP" }, kFrom, raw)),
    iv: b64u.enc(iv),
    ct: b64u.enc(ct),
  };
}

export async function decryptMessage(msg, privKey, me) {
  const ek = msg.to === me ? msg.ek_to : msg.ek_from;
  const raw = await subtle().decrypt({ name: "RSA-OAEP" }, privKey, b64u.dec(ek));
  const aes = await subtle().importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  const pt = await subtle().decrypt(
    { name: "AES-GCM", iv: b64u.dec(msg.iv), additionalData: enc.encode(`${msg.from}>${msg.to}`) },
    aes, b64u.dec(msg.ct));
  return dec.decode(pt);
}
