%% Paire RSA-2048 du serveur. La clé privée ne quitte JAMAIS ce processus :
%% les autres modules demandent seulement « déchiffre ceci » (RSA-OAEP, SHA-256).
-module(sc_keys).
-behaviour(gen_server).
-export([start_link/0, public_jwk/0, fingerprint/0, rsa_decrypt/1]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

start_link() -> gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

public_jwk()      -> gen_server:call(?MODULE, public_jwk).
fingerprint()     -> gen_server:call(?MODULE, fingerprint).
rsa_decrypt(Bin)  -> gen_server:call(?MODULE, {decrypt, Bin}, 10000).

init([]) ->
    {Pub, Priv} = load_or_create(),
    {ok, #{pub => Pub, priv => Priv}}.

handle_call(public_jwk, _From, #{pub := [E, N]} = S) ->
    {reply, #{n => sc_b64:encode(bytes(N)), e => sc_b64:encode(bytes(E))}, S};
handle_call(fingerprint, _From, #{pub := [_E, N]} = S) ->
    Hex = string:lowercase(binary:encode_hex(crypto:hash(sha256, bytes(N)))),
    {reply, binary:part(Hex, 0, 32), S};
handle_call({decrypt, Cipher}, _From, #{priv := Priv} = S) ->
    Reply = try
        {ok, crypto:private_decrypt(rsa, Cipher, Priv,
                                    [{rsa_padding, rsa_pkcs1_oaep_padding},
                                     {rsa_oaep_md, sha256}])}
    catch _:_ -> error
    end,
    {reply, Reply, S}.

handle_cast(_, S) -> {noreply, S}.
handle_info(_, S) -> {noreply, S}.

%% crypto renvoie les composantes RSA en binaires (ou entiers selon la version) : on normalise
bytes(I) when is_integer(I) -> binary:encode_unsigned(I);
bytes(B) when is_binary(B)  -> binary:encode_unsigned(binary:decode_unsigned(B)).

load_or_create() ->
    File = filename:join(sc_config:get(data_dir), "server_key.bin"),
    case file:read_file(File) of
        {ok, Bin} ->
            binary_to_term(Bin, [safe]);
        _ ->
            Key = crypto:generate_key(rsa, {2048, 65537}),
            ok = filelib:ensure_dir(File),
            ok = file:write_file(File, <<>>),
            ok = file:change_mode(File, 8#600),         %% droits restreints AVANT d'écrire
            ok = file:write_file(File, term_to_binary(Key)),
            Key
    end.
