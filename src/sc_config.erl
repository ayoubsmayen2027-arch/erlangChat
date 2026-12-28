%% Configuration par variables d'environnement (valeurs par défaut sûres).
-module(sc_config).
-export([get/1]).
-compile({no_auto_import, [get/1]}).

get(port)        -> int("SC_PORT", 8080);
get(bind)        -> {ok, Ip} = inet:parse_address(str("SC_BIND", "127.0.0.1")), Ip;  %% local par défaut
get(web_root)    -> str("SC_WEB_ROOT", "priv/www");
get(data_dir)    -> str("SC_DATA", "data");
get(session_ttl) -> int("SC_SESSION_TTL", 1800) * 1000;
get(tls) ->
    case {os:getenv("SC_TLS_CERT"), os:getenv("SC_TLS_KEY")} of
        {C, K} when is_list(C), is_list(K), C =/= "", K =/= "" -> {C, K};
        _ -> none
    end.

str(Name, Default) ->
    case os:getenv(Name) of false -> Default; "" -> Default; V -> V end.
int(Name, Default) -> list_to_integer(str(Name, integer_to_list(Default))).
