%% Enveloppe hybride : AES-256-GCM (données) + RSA-OAEP-SHA256 (clé AES).
%% Le client chiffre sa requête avec la clé publique du serveur ; l'AAD lie l'enveloppe à un endpoint.
-module(sc_envelope).
-export([open/2]).

open(F, Aad) ->
    try
        {ok, EK} = sc_b64:decode(maps:get(<<"ek">>, F)),
        {ok, IV} = sc_b64:decode(maps:get(<<"iv">>, F)),
        {ok, CT} = sc_b64:decode(maps:get(<<"ct">>, F)),
        256 = byte_size(EK),
        12  = byte_size(IV),
        true = byte_size(CT) > 16 andalso byte_size(CT) < 16384,
        {ok, Key} = sc_keys:rsa_decrypt(EK),
        32 = byte_size(Key),
        L = byte_size(CT) - 16,
        <<C:L/binary, Tag:16/binary>> = CT,
        case crypto:crypto_one_time_aead(aes_256_gcm, Key, IV, C, Aad, Tag, false) of
            Plain when is_binary(Plain) -> {ok, Plain};
            _ -> error
        end
    catch _:_ -> error
    end.
