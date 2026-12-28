#!/bin/sh
# Certificat auto-signé pour tester HTTPS en local.
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout certs/key.pem -out certs/cert.pem
chmod 600 certs/key.pem
echo "Lancer avec : SC_TLS_CERT=certs/cert.pem SC_TLS_KEY=certs/key.pem ./run.sh"
