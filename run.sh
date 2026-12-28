#!/bin/sh
# Compile (erl -make) puis lance le serveur. Aucune dépendance : Erlang/OTP 25+ uniquement.
set -e
cd "$(dirname "$0")"
mkdir -p ebin
erl -noshell -make
exec erl -pa ebin -s securechat start
