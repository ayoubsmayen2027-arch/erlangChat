%% Serveur HTTP(S) minimal : gen_tcp ou ssl (TLS 1.2/1.3 si certificat fourni).
%% Limites : taille des en-têtes/corps, nombre de connexions, timeouts.
-module(sc_http).
-export([start_link/0]).

-define(MAX_BODY, 65536).
-define(MAX_HEADERS, 60).
-define(MAX_CONNS, 400).

-record(c, {mod, sock}).

start_link() -> {ok, spawn_link(fun init/0)}.

init() ->
    ets:new(sc_conns, [public, named_table]),
    ets:insert(sc_conns, {n, 0}),
    Port = sc_config:get(port),
    Base = [binary, {reuseaddr, true}, {active, false}, {backlog, 128}, {ip, sc_config:get(bind)}],
    case sc_config:get(tls) of
        none ->
            {ok, L} = gen_tcp:listen(Port, Base),
            io:format("HTTP  : http://~s:~b  (non chiffre, usage local)~n",
                      [inet:ntoa(sc_config:get(bind)), Port]),
            accept(gen_tcp, L, false);
        {Cert, Key} ->
            {ok, L} = ssl:listen(Port, Base ++ [{certfile, Cert}, {keyfile, Key},
                                                {versions, ['tlsv1.3', 'tlsv1.2']},
                                                {honor_cipher_order, true}]),
            io:format("HTTPS : https://~s:~b~n", [inet:ntoa(sc_config:get(bind)), Port]),
            accept(ssl, L, true)
    end.

accept(Mod, L, Tls) ->
    Res = case Mod of gen_tcp -> gen_tcp:accept(L); ssl -> ssl:transport_accept(L) end,
    case Res of
        {ok, S} ->
            case ets:lookup_element(sc_conns, n, 2) >= ?MAX_CONNS of
                true  -> close(#c{mod = Mod, sock = S});
                false ->
                    P = spawn(fun() -> receive go -> worker(Mod, S, Tls) end end),
                    ok = Mod:controlling_process(S, P),
                    P ! go
            end,
            accept(Mod, L, Tls);
        {error, closed} -> ok;
        {error, _}      -> timer:sleep(100), accept(Mod, L, Tls)
    end.

worker(Mod, S0, Tls) ->
    ets:update_counter(sc_conns, n, 1),
    try
        case handshake(Mod, S0) of
            {ok, S} -> serve(#c{mod = Mod, sock = S}, Tls);
            error   -> ssl:close(S0)
        end
    after
        ets:update_counter(sc_conns, n, -1)
    end.

handshake(gen_tcp, S) -> {ok, S};
handshake(ssl, S) ->
    case ssl:handshake(S, 5000) of {ok, SS} -> {ok, SS}; _ -> error end.

serve(C, Tls) ->
    try
        {ok, {Ip, _}} = peer(C),
        setopts(C, [{packet, http_bin}, {packet_size, 16384}]),
        case recv(C, 10000) of
            {ok, {http_request, M, {abs_path, Raw}, _}} ->
                Hdrs = headers(C, [], 0),
                setopts(C, [{packet, raw}]),
                Body = body(C, Hdrs),
                Req = #{method => norm(M), raw => Raw, headers => Hdrs,
                        body => Body, ip => list_to_binary(inet:ntoa(Ip)), tls => Tls},
                send(C, sc_api:handle(Req), Tls);
            _ -> ok
        end
    catch _:Err ->
        logger:warning("requete en erreur: ~p", [Err]),
        catch send(C, #{code => 400, type => <<"application/json">>,
                        body => <<"{\"error\":\"bad_request\"}">>, headers => []}, Tls)
    after
        close(C)
    end.

headers(C, Acc, N) when N > ?MAX_HEADERS -> exit(too_many_headers), {C, Acc};
headers(C, Acc, N) ->
    case recv(C, 10000) of
        {ok, {http_header, _, Name, _, V}} -> headers(C, [{hname(Name), V} | Acc], N + 1);
        {ok, http_eoh}                     -> Acc;
        {ok, {http_error, _}}              -> exit(bad_header);
        {error, R}                         -> exit({bad_request, R})
    end.

hname(N) when is_atom(N)   -> string:lowercase(atom_to_binary(N));
hname(N) when is_binary(N) -> string:lowercase(N).

norm(M) when is_atom(M) -> atom_to_binary(M);
norm(M)                 -> M.

body(C, Hdrs) ->
    case lists:keyfind(<<"content-length">>, 1, Hdrs) of
        false -> <<>>;
        {_, V} ->
            case binary_to_integer(V) of
                0 -> <<>>;
                N when N < 0; N > ?MAX_BODY -> exit(body_too_large);
                N -> {ok, B} = recv(C, N, 10000), B
            end
    end.

%% ---- réponse + en-têtes de sécurité ----

send(C, #{code := Code, type := CT, body := Body, headers := Extra}, Tls) ->
    Sec = [{"Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"},
           {"X-Content-Type-Options", "nosniff"},
           {"X-Frame-Options", "DENY"},
           {"Referrer-Policy", "no-referrer"},
           {"Cross-Origin-Opener-Policy", "same-origin"},
           {"Cross-Origin-Resource-Policy", "same-origin"},
           {"Permissions-Policy", "camera=(), microphone=(), geolocation=()"},
           {"Cache-Control", "no-store"}],
    Hsts = case Tls of true -> [{"Strict-Transport-Security", "max-age=31536000; includeSubDomains"}]; false -> [] end,
    HeaderLines = [[K, ": ", V, "\r\n"] || {K, V} <- Sec ++ Hsts ++ Extra],
    Head = ["HTTP/1.1 ", integer_to_list(Code), " ", reason(Code), "\r\n",
            "Content-Type: ", CT, "\r\n",
            "Content-Length: ", integer_to_list(iolist_size(Body)), "\r\n",
            HeaderLines, "Connection: close\r\n\r\n"],
    tsend(C, [Head, Body]).

reason(200) -> "OK";
reason(201) -> "Created";
reason(400) -> "Bad Request";
reason(401) -> "Unauthorized";
reason(403) -> "Forbidden";
reason(404) -> "Not Found";
reason(405) -> "Method Not Allowed";
reason(409) -> "Conflict";
reason(429) -> "Too Many Requests";
reason(_)   -> "Internal Server Error".

%% ---- abstraction transport ----
recv(C, T)       -> recv(C, 0, T).
recv(#c{mod = M, sock = S}, Len, T) -> M:recv(S, Len, T).
tsend(#c{mod = M, sock = S}, Data)  -> M:send(S, Data).
close(#c{mod = M, sock = S})        -> M:close(S).
peer(#c{mod = gen_tcp, sock = S})   -> inet:peername(S);
peer(#c{mod = ssl, sock = S})       -> ssl:peername(S).
setopts(#c{mod = gen_tcp, sock = S}, O) -> inet:setopts(S, O);
setopts(#c{mod = ssl, sock = S}, O)     -> ssl:setopts(S, O).
