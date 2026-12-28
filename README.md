# SecureChat — Erlang + HTML/CSS/JS, chiffrement RSA de bout en bout

100 % **Erlang/OTP standard** (crypto, ssl) et **WebCrypto natif** : pas de rebar, pas de dépendance, pas de bibliothèque JS.

## Lancer
```bash
./run.sh                 # compile (erl -make) puis : erl -pa ebin -s securechat start
# ou à la main :
mkdir -p ebin && erl -make && erl -pa ebin -s securechat start
# Windows : run.bat
```
Ouvrir http://localhost:8080 — créer deux comptes (deux onglets/navigateurs) et discuter.
Prérequis : Erlang/OTP 25+ (modules `crypto`, `ssl`, `tools` pour `erl -make`).

HTTPS (obligatoire hors localhost : WebCrypto exige un contexte sécurisé) :
```bash
./gen-cert.sh
SC_TLS_CERT=certs/cert.pem SC_TLS_KEY=certs/key.pem SC_PORT=8443 ./run.sh
```

Tests de bout en bout (utilisent le vrai `scrypto.js` du navigateur, Node 18+) :
```bash
SC_PORT=18080 SC_DATA=/tmp/sc_data ./run.sh &
BASE=http://127.0.0.1:18080 node test/e2e.mjs      # 18 vérifications
```

## Architecture
```
Navigateur (scrypto.js : RSA-OAEP, AES-GCM, PBKDF2)  ──HTTP(S)──►  sc_http (gen_tcp/ssl)
                                                                      └► sc_api (routes, validation)
 sc_sup ─┬ sc_keys   paire RSA-2048 du serveur (clé privée isolée dans ce processus)
         ├ sc_store  ETS : utilisateurs, sessions (hash), messages chiffrés, nonces
         ├ sc_rate   limiteur de débit (fenêtre glissante)
         └ sc_http   serveur HTTP(S) (+ sc_api, sc_envelope, sc_pass, sc_b64, sc_json)
```

## Modèle de sécurité
| Menace | Protection |
|---|---|
| Mot de passe exposé | Il ne quitte jamais le navigateur : PBKDF2 (210 000 it.) → 2 secrets indépendants ; seul `authSecret` part, scellé en RSA-OAEP + AES-GCM ; le serveur le re-hache (PBKDF2 150 000 it. + sel) |
| Lecture des messages par le serveur | Chiffrement **de bout en bout** : AES-256-GCM, clé AES chiffrée en RSA-OAEP pour le destinataire **et** l'expéditeur ; le serveur ne stocke que du chiffré |
| Falsification expéditeur/destinataire | AAD GCM = `expéditeur>destinataire` : toute réattribution casse le déchiffrement |
| Rejeu d'une requête | Horodatage (±60 s) + nonce unique + AAD = endpoint (`login`/`register`) |
| Perte de la clé privée | Sauvegardée sur le serveur **chiffrée** par `wrapKey` (jamais envoyé) ; déverrouillée à la connexion |
| Vol de session / XSS | Cookie `HttpOnly; SameSite=Strict` (`__Host-` + `Secure` en TLS), jeton stocké hashé côté serveur, expiration glissante + max 12 h, CSP stricte sans inline, rendu via `textContent` |
| CSRF | `SameSite=Strict` + en-tête `X-CSRF-Token` obligatoire |
| Force brute / DoS | Limites par IP et par compte, 400 connexions max, corps ≤ 64 Ko, ≤ 60 en-têtes, timeouts, 5000 messages max |
| Énumération / timing | Même réponse 401 + faux hachage si l'utilisateur n'existe pas ; comparaisons en temps constant |
| Path traversal | `..`, `\`, chemins absolus refusés |
| Exposition réseau | Écoute sur `127.0.0.1` par défaut (`SC_BIND=0.0.0.0` pour ouvrir) |
| Clé serveur | Fichier `data/server_key.bin` en mode 600 ; empreinte affichée en console **et** dans l'UI à comparer |

## Variables d'environnement
`SC_PORT` (8080) · `SC_BIND` (127.0.0.1) · `SC_TLS_CERT` / `SC_TLS_KEY` · `SC_DATA` (data) · `SC_SESSION_TTL` (1800 s) · `SC_WEB_ROOT`.

## Limites connues (à connaître avant une mise en production)
- Stockage **en mémoire** : redémarrer le serveur efface comptes et messages (seule la clé RSA du serveur est persistée). Remplacer `sc_store` par Mnesia/DETS/PostgreSQL.
- Sans TLS, un attaquant actif peut remplacer la clé publique du serveur : utilisez HTTPS et vérifiez l'empreinte.
- Les clés publiques des utilisateurs sont fournies par le serveur : un serveur malveillant pourrait en substituer une (comparer les empreintes hors-bande pour une vraie vérification).
- Pas de signature des messages (l'authenticité repose sur la session + l'AAD) ni de forward secrecy (RSA statique).
- Derrière un reverse proxy, l'IP vue est celle du proxy (adapter `sc_http` pour `X-Forwarded-For` de confiance).
- Pour cette démo : la clé privée déchiffrée est gardée dans `sessionStorage` (effacée à la fermeture de l'onglet) ; une CSP stricte limite le risque XSS.
