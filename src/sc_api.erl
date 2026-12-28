%% Routage + logique applicative. Toute entrée est considérée comme hostile.
-module(sc_api).
-export([handle/1]).

-define(JSON, <<"application/json">>).
-define(MAX_SKEW, 60000).

handle(#{raw := Raw, ip := Ip, method := M} = Req) ->
    case uri_string:parse(Raw) of
        #{path := Path} = U ->
            try
                limit({ip, Ip}, 300, 60000),
                dispatch(M, Path, maps:get(query, U, <<>>), Req)
            catch
                throw:{http, Code, Why} -> err(Code, Why);
                _:Err -> logger:error("api: ~p", [Err]), err(500, internal)
            end;
        _ -> err(400, bad_request)
    end.

%% ---------------- routes ----------------

dispatch(<<"GET">>, <<"/api/pubkey">>, _, _) ->
    #{n := N, e := E} = sc_keys:public_jwk(),
    json(200, ["{\"n\":", sc_json:s(N), ",\"e\":", sc_json:s(E),
               ",\"fp\":", sc_json:s(sc_keys:fingerprint()), "}"]);

dispatch(<<"POST">>, <<"/api/register">>, _, #{ip := Ip, body := B}) ->
    limit({register, Ip}, 10, 600000),
    P = open_sealed(B, <<"register">>),
    U = username(P),
    {Salt, Hash} = sc_pass:hash(secret(P)),
    case sc_store:add_user(U, Salt, Hash, pubkey(P), wrapped(P)) of
        ok     -> json(201, <<"{\"ok\":true}">>);
        exists -> err(409, exists)
    end;

dispatch(<<"POST">>, <<"/api/login">>, _, #{ip := Ip, body := B, tls := Tls}) ->
    limit({login_ip, Ip}, 20, 60000),
    P = open_sealed(B, <<"login">>),
    U = username(P),
    A = secret(P),
    limit({login_user, U}, 8, 60000),
    case sc_store:get_user(U) of
        {ok, #{salt := S, hash := H, pub := {N, E}, wrapped := W}} ->
            case sc_pass:verify(A, S, H) of
                true ->
                    {Tok, Csrf} = sc_store:new_session(U),
                    resp(200, ?JSON,
                         ["{\"user\":", sc_json:s(U), ",\"csrf\":", sc_json:s(Csrf),
                          ",\"n\":", sc_json:s(N), ",\"e\":", sc_json:s(E),
                          ",\"wrapped\":", sc_json:s(W), "}"],
                         [{"Set-Cookie", cookie(Tls, Tok)}]);
                false -> err(401, invalid_credentials)
            end;
        none ->
            sc_pass:dummy(A),
            err(401, invalid_credentials)
    end;

dispatch(<<"POST">>, <<"/api/logout">>, _, #{tls := Tls} = Req) ->
    {_U, Csrf} = auth(Req),
    csrf(Req, Csrf),
    sc_store:del_session(session_token(Req)),
    resp(200, ?JSON, <<"{\"ok\":true}">>, [{"Set-Cookie", expired_cookie(Tls)}]);

dispatch(<<"GET">>, <<"/api/me">>, _, Req) ->
    {U, Csrf} = auth(Req),
    json(200, ["{\"user\":", sc_json:s(U), ",\"csrf\":", sc_json:s(Csrf), "}"]);

dispatch(<<"GET">>, <<"/api/users">>, _, Req) ->
    _ = auth(Req),
    Items = [["{\"u\":", sc_json:s(U), ",\"n\":", sc_json:s(N), ",\"e\":", sc_json:s(E), "}"]
             || {U, {N, E}} <- sc_store:users()],
    json(200, ["[", lists:join(",", Items), "]"]);

dispatch(<<"POST">>, <<"/api/messages">>, _, #{body := B} = Req) ->
    {From, Csrf} = auth(Req),
    csrf(Req, Csrf),
    limit({msg, From}, 60, 60000),
    F = form(B),
    To = username(F),
    case sc_store:get_user(To) of none -> fail(404, unknown_recipient); _ -> ok end,
    EkTo   = b64field(F, <<"ek_to">>, 340, 700),
    EkFrom = b64field(F, <<"ek_from">>, 340, 700),
    Iv     = b64field(F, <<"iv">>, 16, 16),
    Ct     = b64field(F, <<"ct">>, 22, 12000),
    Id = sc_store:add_message(From, To, EkTo, EkFrom, Iv, Ct),
    json(201, ["{\"id\":", integer_to_binary(Id), "}"]);

dispatch(<<"GET">>, <<"/api/messages">>, Query, Req) ->
    {U, _} = auth(Req),
    After = safe_int(maps:get(<<"after">>, form(Query), <<"0">>)),
    Items = [["{\"id\":", integer_to_binary(Id), ",\"from\":", sc_json:s(F), ",\"to\":", sc_json:s(T),
              ",\"ek_to\":", sc_json:s(EkT), ",\"ek_from\":", sc_json:s(EkF),
              ",\"iv\":", sc_json:s(Iv), ",\"ct\":", sc_json:s(Ct),
              ",\"ts\":", integer_to_binary(Ts), "}"]
             || #{id := Id, from := F, to := T, ek_to := EkT, ek_from := EkF,
                  iv := Iv, ct := Ct, ts := Ts} <- sc_store:messages(U, After, 200)],
    json(200, ["[", lists:join(",", Items), "]"]);

dispatch(<<"GET">>, <<"/api/", _/binary>>, _, _) -> err(404, not_found);
dispatch(<<"GET">>, Path, _, _) -> static(Path);
dispatch(_, _, _, _) -> err(405, method_not_allowed).

%% ---------------- sécurité : sessions / CSRF ----------------

cookie_name(true)  -> "__Host-sid";
cookie_name(false) -> "sid".

cookie(Tls, Tok) ->
    [cookie_name(Tls), "=", Tok, "; Path=/; HttpOnly; SameSite=Strict; Max-Age=",
     integer_to_list(sc_config:get(session_ttl) div 1000), secure(Tls)].
expired_cookie(Tls) ->
    [cookie_name(Tls), "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", secure(Tls)].
secure(true)  -> "; Secure";
secure(false) -> "".

session_token(#{headers := H, tls := Tls}) ->
    Name = list_to_binary(cookie_name(Tls)),
    Tok = case lists:keyfind(<<"cookie">>, 1, H) of
        false -> undefined;
        {_, V} -> find_cookie(binary:split(V, <<";">>, [global, trim_all]), Name)
    end,
    case Tok of
        T when is_binary(T) -> case sc_b64:valid(T, 20, 64) of true -> T; false -> fail(401, unauthenticated) end;
        _ -> fail(401, unauthenticated)
    end.

find_cookie([], _) -> undefined;
find_cookie([Pair | Rest], Name) ->
    case binary:split(string:trim(Pair), <<"=">>) of
        [Name, V] -> V;
        _ -> find_cookie(Rest, Name)
    end.

auth(Req) ->
    case sc_store:session(session_token(Req)) of
        {ok, U, Csrf} -> {U, Csrf};
        none -> fail(401, unauthenticated)
    end.

%% Jeton CSRF (en-tête personnalisé) en plus de SameSite=Strict
csrf(#{headers := H}, Csrf) ->
    Got = case lists:keyfind(<<"x-csrf-token">>, 1, H) of {_, V} -> V; false -> <<>> end,
    case sc_pass:eq(Got, Csrf) of true -> ok; false -> fail(403, csrf) end.

%% ---------------- enveloppe RSA/AES ----------------

open_sealed(Body, Aad) ->
    case sc_envelope:open(form(Body), Aad) of
        {ok, Plain} ->
            P = form(Plain),
            Ts = safe_int(maps:get(<<"ts">>, P, <<"0">>)),
            case abs(erlang:system_time(millisecond) - Ts) =< ?MAX_SKEW of
                true -> ok; false -> fail(400, stale_request)
            end,
            Nonce = b64field(P, <<"nonce">>, 16, 64),
            case sc_store:fresh_nonce(Nonce) of
                true -> ok; false -> fail(400, replay)
            end,
            P;
        error -> fail(400, bad_envelope)
    end.

%% ---------------- validation ----------------

form(Bin) ->
    case uri_string:dissect_query(Bin) of
        L when is_list(L) ->
            maps:from_list([{iob(K), iob(V)} || {K, V} <- L, is_binary(V) orelse is_list(V)]);
        _ -> fail(400, bad_form)
    end.
iob(X) -> unicode:characters_to_binary(X).

field(M, K) ->
    case maps:find(K, M) of {ok, V} -> V; error -> fail(400, missing_field) end.

username(M) ->
    V = field(M, case maps:is_key(<<"u">>, M) of true -> <<"u">>; false -> <<"to">> end),
    case re:run(V, <<"^[a-z0-9_]{3,20}$">>, [{capture, none}]) of
        match -> V; nomatch -> fail(400, bad_username)
    end.

secret(M) ->   %% 32 octets en base64url = 43 caractères
    V = field(M, <<"a">>),
    case sc_b64:valid(V, 43, 43) andalso sc_b64:decode(V) of
        {ok, Bin} when byte_size(Bin) =:= 32 -> Bin;
        _ -> fail(400, bad_secret)
    end.

pubkey(M) ->
    N = b64field(M, <<"pn">>, 340, 700),
    case sc_b64:decode(N) of
        {ok, Bin} when byte_size(Bin) >= 256, byte_size(Bin) =< 512 ->
            case binary:last(Bin) band 1 of 1 -> ok; _ -> fail(400, bad_pubkey) end;
        _ -> fail(400, bad_pubkey)
    end,
    {N, <<"AQAB">>}.

wrapped(M) -> b64field(M, <<"wrapped">>, 40, 8000).

b64field(M, K, Min, Max) ->
    V = field(M, K),
    case sc_b64:valid(V, Min, Max) of true -> V; false -> fail(400, bad_field) end.

safe_int(B) ->
    try binary_to_integer(B) of N when N >= 0 -> N; _ -> 0 catch _:_ -> 0 end.

limit(Key, Max, Win) ->
    case sc_rate:check(Key, Max, Win) of ok -> ok; limited -> fail(429, rate_limited) end.

%% ---------------- réponses ----------------

fail(Code, Why) -> throw({http, Code, Why}).
resp(Code, CT, Body, Headers) -> #{code => Code, type => CT, body => Body, headers => Headers}.
json(Code, Body) -> resp(Code, ?JSON, Body, []).
err(Code, Why) ->
    json(Code, ["{\"error\":", sc_json:s(atom_to_binary(Why)), "}"]).

%% ---------------- fichiers statiques ----------------

static(Path) ->
    Rel = case Path of <<"/">> -> <<"index.html">>; <<"/", R/binary>> -> R; _ -> <<>> end,
    Bad = Rel =:= <<>> orelse binary:first(Rel) =:= $/ orelse
          binary:match(Rel, [<<"..">>, <<"\\">>, <<0>>]) =/= nomatch,
    case Bad of
        true -> err(404, not_found);
        false ->
            File = filename:join(sc_config:get(web_root), binary_to_list(Rel)),
            case file:read_file(File) of
                {ok, Bin} -> resp(200, mime(File), Bin, []);
                _ -> err(404, not_found)
            end
    end.

mime(File) ->
    case filename:extension(File) of
        ".html" -> <<"text/html; charset=utf-8">>;
        ".css"  -> <<"text/css; charset=utf-8">>;
        ".js"   -> <<"text/javascript; charset=utf-8">>;
        _       -> <<"application/octet-stream">>
    end.
