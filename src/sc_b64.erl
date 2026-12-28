%% Base64url sans padding (compatible OTP 25).
-module(sc_b64).
-export([encode/1, decode/1, valid/3]).

encode(Bin) ->
    << <<(url(C))>> || <<C>> <= base64:encode(Bin), C =/= $= >>.

decode(B) when is_binary(B) ->
    case re:run(B, <<"^[A-Za-z0-9_-]*$">>, [{capture, none}]) of
        match when byte_size(B) rem 4 =/= 1 ->
            Std = << <<(std(C))>> || <<C>> <= B >>,
            Pad = binary:copy(<<"=">>, (4 - byte_size(B) rem 4) rem 4),
            try {ok, base64:decode(<<Std/binary, Pad/binary>>)} catch _:_ -> error end;
        _ -> error
    end;
decode(_) -> error.

%% Chaine base64url de longueur Min..Max ?
valid(B, Min, Max) when is_binary(B) ->
    byte_size(B) >= Min andalso byte_size(B) =< Max andalso
    re:run(B, <<"^[A-Za-z0-9_-]+$">>, [{capture, none}]) =:= match;
valid(_, _, _) -> false.

url($+) -> $-;
url($/) -> $_;
url(C)  -> C.
std($-) -> $+;
std($_) -> $/;
std(C)  -> C.
