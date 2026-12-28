// Test de bout en bout : utilise le VRAI code crypto du navigateur (scrypto.js) contre le serveur Erlang.
//   Terminal 1 : SC_PORT=18080 SC_DATA=/tmp/sc_test_data ./run.sh
//   Terminal 2 : BASE=http://127.0.0.1:18080 node test/e2e.mjs
import { webcrypto } from "node:crypto";
import assert from "node:assert/strict";
globalThis.crypto ??= webcrypto;
const sc = await import("../priv/www/scrypto.js");

const BASE = process.env.BASE || "http://127.0.0.1:18080";
let passed = 0;
const ok = (name) => { passed++; console.log("  ✓", name); };

async function call(path, { method = "GET", body, csrf, cookie } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/x-www-form-urlencoded";
  if (csrf) headers["X-CSRF-Token"] = csrf;
  if (cookie) headers["Cookie"] = cookie;
  const res = await fetch(BASE + path, { method, headers, body });
  let data = null; try { data = await res.json(); } catch {}
  return { res, data };
}

const suffix = Math.random().toString(36).slice(2, 7);
const A = "alice_" + suffix, B = "bob_" + suffix;
const PW = "correct horse battery staple";

const pub = (await call("/api/pubkey")).data;
const serverKey = await sc.importPublic(pub);
assert.equal(pub.fp, await sc.fingerprint(pub.n));  ok("clé publique serveur + empreinte cohérente");

async function register(u) {
  const { wrapKey, authSecret } = await sc.deriveSecrets(u, PW);
  const keys = await sc.generateUserKeys();
  const wrapped = await sc.wrapPrivate(keys.priv, wrapKey, u);
  const body = await sc.sealFor(serverKey, "register", { u, a: authSecret, pn: keys.pub.n, wrapped });
  return { r: await call("/api/register", { method: "POST", body }), keys, body };
}
async function login(u, pw = PW) {
  const { wrapKey, authSecret } = await sc.deriveSecrets(u, pw);
  const body = await sc.sealFor(serverKey, "login", { u, a: authSecret });
  const r = await call("/api/login", { method: "POST", body });
  return { r, body, wrapKey };
}

// --- inscription / connexion ---
assert.equal((await register(A)).r.res.status, 201);
const regB = await register(B); assert.equal(regB.r.res.status, 201);
assert.equal((await register(A)).r.res.status, 409);               ok("inscription (+ doublon refusé)");

const rep = await call("/api/register", { method: "POST", body: regB.body });
assert.equal(rep.res.status, 400); assert.equal(rep.data.error, "replay");   ok("rejeu d'enveloppe refusé (nonce)");

const bad = await login(A, "mauvais mot de passe 123");
assert.equal(bad.r.res.status, 401);                               ok("mauvais mot de passe -> 401");

const la = await login(A); assert.equal(la.r.res.status, 200);
const cookieA = la.r.res.headers.get("set-cookie");
assert.match(cookieA, /HttpOnly/); assert.match(cookieA, /SameSite=Strict/);   ok("cookie de session HttpOnly + SameSite=Strict");
const sidA = cookieA.split(";")[0];
const privA = await sc.importPrivate(await sc.unwrapPrivate(la.r.data.wrapped, la.wrapKey, A));
const csrfA = la.r.data.csrf;

const lb = await login(B);
const sidB = lb.r.res.headers.get("set-cookie").split(";")[0];
const privB = await sc.importPrivate(await sc.unwrapPrivate(lb.r.data.wrapped, lb.wrapKey, B));
ok("connexion + déverrouillage de la clé privée côté client");

// --- contrôle d'accès ---
assert.equal((await call("/api/users")).res.status, 401);          ok("API protégée sans session -> 401");
const forged = await login("nobody_" + suffix);
assert.equal(forged.r.res.status, 401);                            ok("utilisateur inconnu -> 401 (même réponse)");

// --- messages E2E ---
const users = (await call("/api/users", { cookie: sidA })).data;
const ub = users.find((u) => u.u === B), ua = users.find((u) => u.u === A);
const enc = await sc.encryptMessage("Salut Bob 🔐 <b>html</b>", A, B, { n: ua.n, e: ua.e }, { n: ub.n, e: ub.e });
const form = new URLSearchParams({ to: B, ...enc }).toString();

assert.equal((await call("/api/messages", { method: "POST", body: form, cookie: sidA })).res.status, 403);   ok("envoi sans jeton CSRF -> 403");
const sent = await call("/api/messages", { method: "POST", body: form, cookie: sidA, csrf: csrfA });
assert.equal(sent.res.status, 201);                                 ok("message chiffré envoyé");

const inbox = (await call("/api/messages?after=0", { cookie: sidB })).data;
assert.equal(inbox.length, 1);
assert.ok(!JSON.stringify(inbox).includes("Salut"));                ok("le serveur ne stocke que du chiffré");
assert.equal(await sc.decryptMessage(inbox[0], privB, B), "Salut Bob 🔐 <b>html</b>");   ok("Bob déchiffre le message");
const outbox = (await call("/api/messages?after=0", { cookie: sidA })).data;
assert.equal(await sc.decryptMessage(outbox[0], privA, A), "Salut Bob 🔐 <b>html</b>");    ok("Alice relit son message envoyé");

// altération : le serveur ne peut pas réattribuer le message à un autre expéditeur
await assert.rejects(sc.decryptMessage({ ...inbox[0], from: "mallory" }, privB, B));      ok("falsification de l'expéditeur détectée (AAD)");
const eve = await sc.generateUserKeys();
await assert.rejects(sc.decryptMessage(inbox[0], await sc.importPrivate(eve.priv), B));   ok("un tiers (autre clé RSA) ne peut pas déchiffrer");

// --- en-têtes de sécurité ---
const h = (await call("/")).res.headers;
assert.match(h.get("content-security-policy"), /default-src 'none'/);
assert.equal(h.get("x-content-type-options"), "nosniff");
assert.equal(h.get("x-frame-options"), "DENY");                     ok("en-têtes CSP / nosniff / X-Frame-Options");
assert.equal((await fetch(BASE + "//etc/passwd")).status, 404);
assert.equal((await fetch(BASE + "/..%2f..%2fetc/passwd")).status, 404); ok("path traversal bloqué");

// --- déconnexion ---
assert.equal((await call("/api/logout", { method: "POST", body: "", cookie: sidA, csrf: csrfA })).res.status, 200);
assert.equal((await call("/api/users", { cookie: sidA })).res.status, 401);  ok("déconnexion invalide la session");

console.log(`\n${passed} vérifications OK`);
