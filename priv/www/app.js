// Interface SecureChat — JavaScript natif, aucune bibliothèque. Les données serveur sont affichées via textContent.
import * as sc from "./scrypto.js";

const $ = (s) => document.querySelector(s);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

const S = {                       // état en mémoire
  serverKey: null, user: null, csrf: null, priv: null, myPub: null,
  users: [], peer: null, lastId: 0, convos: new Map(), timer: null, busy: false,
};
const store = {
  get: (k) => { try { return JSON.parse(sessionStorage.getItem(k)); } catch { return null; } },
  set: (k, v) => { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch { /* ignore */ } },
  clear: () => { try { sessionStorage.clear(); } catch { /* ignore */ } },
};

function status(msg, ok = false) { const s = $("#status"); s.textContent = msg || ""; s.className = ok ? "ok" : ""; }

async function api(path, { method = "GET", body, csrf } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/x-www-form-urlencoded";
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const res = await fetch(path, { method, headers, body, credentials: "same-origin" });
  let data = null;
  try { data = await res.json(); } catch { /* non JSON */ }
  if (!res.ok) { const e = new Error((data && data.error) || `HTTP ${res.status}`); e.status = res.status; throw e; }
  return data;
}

/* ---------- authentification ---------- */
let mode = "login";
$("#auth-toggle").addEventListener("click", () => {
  mode = mode === "login" ? "register" : "login";
  $("#auth-title").textContent = mode === "login" ? "Connexion" : "Créer un compte";
  $("#auth-submit").textContent = mode === "login" ? "Se connecter" : "S'inscrire";
  $("#auth-toggle").textContent = mode === "login" ? "Pas de compte ? S'inscrire" : "Déjà inscrit ? Se connecter";
  status("");
});

$("#auth-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (S.busy) return;
  S.busy = true; $("#auth-submit").disabled = true;
  const username = $("#username").value.trim();
  const password = $("#password").value;
  try {
    status("Dérivation de la clé (PBKDF2)…", true);
    const { wrapKey, authSecret } = await sc.deriveSecrets(username, password);
    if (mode === "register") {
      status("Génération de votre paire RSA-2048…", true);
      const keys = await sc.generateUserKeys();
      const wrapped = await sc.wrapPrivate(keys.priv, wrapKey, username);
      await api("/api/register", { method: "POST",
        body: await sc.sealFor(S.serverKey, "register", { u: username, a: authSecret, pn: keys.pub.n, wrapped }) });
    }
    const r = await api("/api/login", { method: "POST",
      body: await sc.sealFor(S.serverKey, "login", { u: username, a: authSecret }) });
    const privJwk = await sc.unwrapPrivate(r.wrapped, wrapKey, username);
    store.set("sc", { user: r.user, csrf: r.csrf, priv: privJwk, pub: { n: r.n, e: r.e } });
    $("#password").value = "";
    await enterApp();
  } catch (e) {
    status(e.status === 401 ? "Identifiants invalides." : e.status === 409 ? "Nom déjà pris." :
           e.status === 429 ? "Trop de tentatives, patientez." : "Erreur : " + e.message);
  } finally { S.busy = false; $("#auth-submit").disabled = false; }
});

async function enterApp() {
  const sess = store.get("sc");
  S.user = sess.user; S.csrf = sess.csrf; S.myPub = sess.pub;
  S.priv = await sc.importPrivate(sess.priv);
  S.lastId = 0; S.convos = new Map(); S.peer = null;
  $("#auth").hidden = true; $("#chat").hidden = false; $("#whoami").hidden = false;
  $("#me").textContent = S.user;
  status("");
  await refreshUsers();
  await poll();
  clearInterval(S.timer);
  S.timer = setInterval(() => { poll(); }, 3000);
}

$("#logout").addEventListener("click", () => logout(true));
async function logout(callServer) {
  clearInterval(S.timer);
  if (callServer && S.csrf) { try { await api("/api/logout", { method: "POST", body: "", csrf: S.csrf }); } catch { /* session déjà expirée */ } }
  store.clear();
  Object.assign(S, { user: null, csrf: null, priv: null, peer: null });
  $("#chat").hidden = true; $("#whoami").hidden = true; $("#auth").hidden = false;
  $("#messages").replaceChildren();
}

/* ---------- utilisateurs & messages ---------- */
async function refreshUsers() {
  S.users = await api("/api/users");
  const ul = $("#users");
  ul.replaceChildren(...S.users.map((u) => {
    const li = el("li", u.u === S.peer ? "active" : "", u.u === S.user ? `${u.u} (moi)` : u.u);
    li.addEventListener("click", () => selectPeer(u.u));
    return li;
  }));
}

function selectPeer(name) {
  S.peer = name;
  $("#peer").textContent = "Conversation avec " + name;
  $("#text").disabled = false; $("#send").disabled = false;
  refreshUsers().catch(() => {});
  render();
}

async function poll() {
  try {
    const msgs = await api(`/api/messages?after=${S.lastId}`);
    for (const m of msgs) {
      S.lastId = Math.max(S.lastId, m.id);
      const other = m.from === S.user ? m.to : m.from;
      let text, bad = false;
      try { text = await sc.decryptMessage(m, S.priv, S.user); }
      catch { text = "[message impossible à déchiffrer]"; bad = true; }
      if (!S.convos.has(other)) S.convos.set(other, []);
      S.convos.get(other).push({ id: m.id, mine: m.from === S.user, text, ts: m.ts, bad });
    }
    if (msgs.length) render();
  } catch (e) {
    if (e.status === 401) { await logout(false); status("Session expirée, reconnectez-vous."); }
  }
}

function render() {
  const list = $("#messages");
  const items = (S.convos.get(S.peer) || []).map((m) => {
    const li = el("li", (m.mine ? "mine " : "") + (m.bad ? "bad" : ""), m.text);
    li.append(el("small", "", new Date(m.ts).toLocaleTimeString()));
    return li;
  });
  list.replaceChildren(...items);
  list.scrollTop = list.scrollHeight;
}

$("#send-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const text = $("#text").value.trim();
  if (!text || !S.peer) return;
  try {
    const peer = S.users.find((u) => u.u === S.peer);
    const body = new URLSearchParams({ to: S.peer,
      ...(await sc.encryptMessage(text, S.user, S.peer, S.myPub, { n: peer.n, e: peer.e })) }).toString();
    await api("/api/messages", { method: "POST", body, csrf: S.csrf });
    $("#text").value = "";
    await poll();
  } catch (e) { status("Envoi impossible : " + e.message); }
});

/* ---------- démarrage ---------- */
(async function init() {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    status("WebCrypto indisponible : utilisez HTTPS ou localhost."); return;
  }
  try {
    const k = await api("/api/pubkey");
    S.serverKey = await sc.importPublic(k);
    $("#fp").textContent = await sc.fingerprint(k.n);
  } catch (e) { status("Serveur injoignable : " + e.message); return; }
  const sess = store.get("sc");
  if (sess) {
    try { await api("/api/me"); await enterApp(); } catch { store.clear(); }
  }
})();
