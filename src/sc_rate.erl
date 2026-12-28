%% Limiteur de débit à fenêtre glissante (par clé : IP, utilisateur...).
-module(sc_rate).
-behaviour(gen_server).
-export([start_link/0, check/3]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2]).

start_link() -> gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%% ok | limited
check(Key, Max, WindowMs) -> gen_server:call(?MODULE, {check, Key, Max, WindowMs}).

init([]) -> erlang:send_after(60000, self(), sweep), {ok, #{}}.

handle_call({check, K, Max, Win}, _From, M) ->
    Now = erlang:monotonic_time(millisecond),
    Ts = case maps:get(K, M, none) of none -> []; {_, L} -> L end,
    Fresh = [T || T <- Ts, Now - T < Win],
    case length(Fresh) >= Max of
        true  -> {reply, limited, M#{K => {Win, Fresh}}};
        false -> {reply, ok, M#{K => {Win, [Now | Fresh]}}}
    end.

handle_cast(_, M) -> {noreply, M}.

handle_info(sweep, M) ->
    Now = erlang:monotonic_time(millisecond),
    erlang:send_after(60000, self(), sweep),
    {noreply, maps:filter(fun(_, {W, Ts}) -> lists:any(fun(T) -> Now - T < W end, Ts) end, M)};
handle_info(_, M) -> {noreply, M}.
