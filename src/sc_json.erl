-module(sc_json).
-export([s/1, escape/1]).

%% Chaine JSON échappée
s(Bin) -> [$", escape(Bin), $"].

escape(L) when is_list(L) -> escape(iolist_to_binary(L));
escape(Bin) when is_binary(Bin) -> iolist_to_binary([esc(C) || <<C>> <= Bin]).

esc($")  -> <<"\\\"">>;
esc($\\) -> <<"\\\\">>;
esc($\n) -> <<"\\n">>;
esc($\r) -> <<"\\r">>;
esc($\t) -> <<"\\t">>;
esc(C) when C < 32 -> io_lib:format("\\u~4.16.0b", [C]);
esc(C) -> <<C>>.
