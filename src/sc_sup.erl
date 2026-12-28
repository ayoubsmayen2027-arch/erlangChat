-module(sc_sup).
-behaviour(supervisor).
-export([start_link/0, init/1]).

start_link() -> supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    Child = fun(M) -> #{id => M, start => {M, start_link, []}, shutdown => 5000} end,
    {ok, {#{strategy => one_for_one, intensity => 10, period => 10},
          [Child(sc_keys), Child(sc_store), Child(sc_rate), Child(sc_http)]}}.
