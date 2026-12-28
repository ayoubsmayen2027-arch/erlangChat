%% Stockage en mémoire (ETS) : utilisateurs, sessions, messages chiffrés, nonces anti-rejeu.
%% Le serveur ne stocke que des blobs chiffrés de bout en bout : il ne peut pas lire les messages.
-module(sc_store).
-behaviour(gen_server).
-export([start_link/0, add_user/5, get_user/1, users/0,
         new_session/1, session/1, del_session/1,
         add_message/6, messages/3, fresh_nonce/1]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

-define(MAX_MSGS, 5000).
-define(MAX_SESSION_AGE, 12 * 3600 * 1000).
-define(NONCE_TTL, 300000).

start_link() -> gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

add_user(U, Salt, Hash, Pub, Wrapped) -> gen_server:call(?MODULE, {add_user, U, Salt, Hash, Pub, Wrapped}).
get_user(U)       -> gen_server:call(?MODULE, {get_user, U}).
users()           -> gen_server:call(?MODULE, users).
new_session(U)    -> gen_server:call(?MODULE, {new_session, U}).
session(Token)    -> gen_server:call(?MODULE, {session, Token}).
del_session(Tok)  -> gen_server:call(?MODULE, {del_session, Tok}).
add_message(From, To, EkTo, EkFrom, Iv, Ct) ->
    gen_server:call(?MODULE, {add_message, From, To, EkTo, EkFrom, Iv, Ct}).
messages(User, After, Limit) -> gen_server:call(?MODULE, {messages, User, After, Limit}).
fresh_nonce(N)    -> gen_server:call(?MODULE, {nonce, N}).

init([]) ->
    [ets:new(T, [named_table, set, protected]) || T <- [sc_users, sc_sessions, sc_nonces]],
    ets:new(sc_msgs, [named_table, ordered_set, protected]),
    erlang:send_after(60000, self(), sweep),
    {ok, 1}.

now_ms() -> erlang:system_time(millisecond).
tokhash(Tok) -> crypto:hash(sha256, Tok).   %% on ne garde que le hash du token

handle_call({add_user, U, Salt, Hash, Pub, W}, _From, N) ->
    R = ets:insert_new(sc_users, {U, #{salt => Salt, hash => Hash, pub => Pub, wrapped => W}}),
    {reply, case R of true -> ok; false -> exists end, N};
handle_call({get_user, U}, _From, N) ->
    {reply, case ets:lookup(sc_users, U) of [{_, M}] -> {ok, M}; [] -> none end, N};
handle_call(users, _From, N) ->
    {reply, lists:sort([{U, P} || {U, #{pub := P}} <- ets:tab2list(sc_users)]), N};
handle_call({new_session, U}, _From, N) ->
    Tok  = sc_b64:encode(crypto:strong_rand_bytes(32)),
    Csrf = sc_b64:encode(crypto:strong_rand_bytes(16)),
    Now = now_ms(),
    ets:insert(sc_sessions, {tokhash(Tok), U, Csrf, Now + sc_config:get(session_ttl), Now}),
    {reply, {Tok, Csrf}, N};
handle_call({session, Tok}, _From, N) ->
    Now = now_ms(), H = tokhash(Tok),
    Reply = case ets:lookup(sc_sessions, H) of
        [{_, U, Csrf, Exp, Created}] when Exp > Now, Now - Created < ?MAX_SESSION_AGE ->
            ets:insert(sc_sessions, {H, U, Csrf, Now + sc_config:get(session_ttl), Created}),  %% expiration glissante
            {ok, U, Csrf};
        _ -> ets:delete(sc_sessions, H), none
    end,
    {reply, Reply, N};
handle_call({del_session, Tok}, _From, N) ->
    ets:delete(sc_sessions, tokhash(Tok)), {reply, ok, N};
handle_call({add_message, From, To, EkTo, EkFrom, Iv, Ct}, _From, N) ->
    ets:insert(sc_msgs, {N, #{id => N, from => From, to => To, ek_to => EkTo, ek_from => EkFrom,
                              iv => Iv, ct => Ct, ts => now_ms()}}),
    case ets:info(sc_msgs, size) > ?MAX_MSGS of
        true  -> ets:delete(sc_msgs, ets:first(sc_msgs));
        false -> ok
    end,
    {reply, N, N + 1};
handle_call({messages, User, After, Limit}, _From, N) ->
    {reply, collect(User, ets:next(sc_msgs, After), Limit, []), N};
handle_call({nonce, Nonce}, _From, N) ->
    {reply, ets:insert_new(sc_nonces, {Nonce, now_ms() + ?NONCE_TTL}), N}.

handle_cast(_, N) -> {noreply, N}.

handle_info(sweep, N) ->
    Now = now_ms(),
    erlang:send_after(60000, self(), sweep),
    ets:select_delete(sc_sessions, [{{'_', '_', '_', '$1', '_'}, [{'<', '$1', Now}], [true]}]),
    ets:select_delete(sc_nonces,   [{{'_', '$1'}, [{'<', '$1', Now}], [true]}]),
    {noreply, N};
handle_info(_, N) -> {noreply, N}.

collect(_User, '$end_of_table', _Limit, Acc) -> lists:reverse(Acc);
collect(_User, _Key, 0, Acc) -> lists:reverse(Acc);
collect(User, Key, Limit, Acc) ->
    [{_, #{from := F, to := T} = M}] = ets:lookup(sc_msgs, Key),
    Next = ets:next(sc_msgs, Key),
    case F =:= User orelse T =:= User of
        true  -> collect(User, Next, Limit - 1, [M | Acc]);
        false -> collect(User, Next, Limit, Acc)
    end.
