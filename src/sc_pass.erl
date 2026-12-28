%% Le serveur ne voit jamais le mot de passe : il reçoit un « authSecret » dérivé côté client
%% et le re-hache (PBKDF2-HMAC-SHA256 + sel aléatoire) avant stockage.
-module(sc_pass).
-export([hash/1, verify/3, dummy/1, eq/2]).

-define(ITER, 150000).

hash(Secret) ->
    Salt = crypto:strong_rand_bytes(16),
    {Salt, derive(Secret, Salt)}.

verify(Secret, Salt, Hash) -> eq(derive(Secret, Salt), Hash).

%% Même coût CPU quand l'utilisateur n'existe pas (anti-énumération par timing)
dummy(Secret) -> _ = derive(Secret, <<0:128>>), ok.

derive(Secret, Salt) -> crypto:pbkdf2_hmac(sha256, Secret, Salt, ?ITER, 32).

%% Comparaison en temps constant
eq(A, B) when is_binary(A), is_binary(B), byte_size(A) =:= byte_size(B) ->
    Acc = lists:foldl(fun({X, Y}, Z) -> Z bor (X bxor Y) end, 0,
                      lists:zip(binary_to_list(A), binary_to_list(B))),
    Acc =:= 0;
eq(_, _) -> false.
