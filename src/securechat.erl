%% Point d'entrée :  erl -pa ebin -s securechat start
-module(securechat).
-export([start/0, stop/0]).

start() ->
    {ok, _} = application:ensure_all_started(crypto),
    {ok, _} = application:ensure_all_started(ssl),
    {ok, Sup} = sc_sup:start_link(),
    unlink(Sup),                      %% survit à la fin du processus appelant
    io:format("~nEmpreinte RSA du serveur : ~s~n", [sc_keys:fingerprint()]),
    ok.

stop() ->
    case whereis(sc_sup) of
        undefined -> ok;
        Pid -> exit(Pid, shutdown), ok
    end.
