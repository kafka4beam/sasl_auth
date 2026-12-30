%%--------------------------------------------------------------------
%% Copyright (c) 2020-2024 EMQ Technologies Co., Ltd. All Rights Reserved.
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.
%%--------------------------------------------------------------------

-module(sasl_auth_scram_SUITE).

-compile(export_all).
-compile(nowarn_export_all).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-define(APP, sasl_auth).

init_per_suite(Config) ->
    _ = application:load(?APP),
    %% Port program dir
    BinDir = filename:join([code:lib_dir(?APP), "test/bin/"]),
    [{bin_dir, BinDir} | Config].

end_per_suite(_Config) ->
    ok.

all() ->
    [
        t_scram,
        t_scram_neg,
        t_saslname_decode,
        t_saslname_encode,
        t_scram_saslname,
        t_interop_python_client_saslname,
        t_interop_kpro_scram,
        t_interop_python_client_password_mismatch,
        t_interop_python_client_algo_mismatch,
        t_interop_python_client,
        t_interop_kpro_scram_neg
    ].

t_scram(_) ->
    Username = <<"admin">>,
    Password = <<"public">>,
    IterationCount = 4096,
    Algorithm = sha256,

    {StoredKey, ServerKey, Salt} = generate_authentication_info(Password, #{
        algorithm => Algorithm, iteration_count => IterationCount
    }),
    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    ClientFirstMessage = sasl_auth_scram:client_first_message(Username),

    ct:pal("ClientFirst: ~p", [ClientFirstMessage]),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    ct:pal("ServerFirst: ~p~nStates:~p", [ServerFirstMessage, ServerCache]),
    {continue, ClientFinalMessage, ClientCache} =
        check_server_first_message(
            ServerFirstMessage,
            #{
                client_first_message => ClientFirstMessage,
                password => Password,
                algorithm => Algorithm
            }
        ),

    ct:pal("ClientFinal: ~p~n:State~p", [ClientFinalMessage, ClientCache]),
    {ok, ServerFinalMessage} =
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        ),

    ct:pal("ServerFinal: ~p", [ServerFinalMessage]),
    ok = check_server_final_message(
        ServerFinalMessage, ClientCache#{algorithm => Algorithm}
    ).

t_scram_neg(_) ->
    Username = <<"admin">>,
    %% WHEN:  Client & Server using different password
    Password = <<"public">>,
    Password2 = <<"private">>,
    IterationCount = 4096,
    Algorithm = sha256,

    {StoredKey, ServerKey, Salt} = generate_authentication_info(Password, #{
        algorithm => Algorithm, iteration_count => IterationCount
    }),
    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    ClientFirstMessage = client_first_message(Username),

    ct:pal("ClientFirst: ~p", [ClientFirstMessage]),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    ct:pal("ServerFirst: ~p~nStates:~p", [ServerFirstMessage, ServerCache]),
    {continue, ClientFinalMessage, ClientCache} =
        check_server_first_message(
            ServerFirstMessage,
            #{
                client_first_message => ClientFirstMessage,
                password => Password2,
                algorithm => Algorithm
            }
        ),

    ct:pal("ClientFinal: ~p~n:State~p", [ClientFinalMessage, ClientCache]),
    %% THEN: validation failed
    ?assertEqual(
        {error, 'other-error'},
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        )
    ).

%% @doc The server decodes "=2C" to "," and "=3D" to "=" in the user name and the authzid,
%% and rejects any other "=" and any NUL (RFC 5802, section 5.1).
t_saslname_decode(_) ->
    LookUp = fun(Name) ->
        Self = self(),
        RetrieveFun = fun(User) ->
            Self ! {looked_up, User},
            {error, not_found}
        end,
        Result = check_client_first_message(
            <<"n,,n=", Name/binary, ",r=abc">>,
            #{iteration_count => 4096, retrieve => RetrieveFun}
        ),
        receive
            {looked_up, User} ->
                ?assertEqual(ignore, Result),
                {ok, User}
        after 0 ->
            Result
        end
    end,
    ?assertEqual({ok, <<"plain">>}, LookUp(<<"plain">>)),
    ?assertEqual({ok, <<"a,b">>}, LookUp(<<"a=2Cb">>)),
    ?assertEqual({ok, <<"a=b">>}, LookUp(<<"a=3Db">>)),
    ?assertEqual({ok, <<"a,">>}, LookUp(<<"a=2C">>)),
    ?assertEqual({ok, <<",b">>}, LookUp(<<"=2Cb">>)),
    ?assertEqual({ok, <<"a=2Cb">>}, LookUp(<<"a=3D2Cb">>)),
    ?assertEqual({ok, <<",=">>}, LookUp(<<"=2C=3D">>)),
    %% No "=" before them, so they are not escape sequences.
    ?assertEqual({ok, <<"2C">>}, LookUp(<<"2C">>)),
    ?assertEqual({ok, <<"3D">>}, LookUp(<<"3D">>)),
    ?assertEqual({ok, <<"a2c">>}, LookUp(<<"a2c">>)),
    %% Escape sequences are case-sensitive.
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a=2cb">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a=b">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a=">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"=">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a=2">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a=3Db=x">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a", 0, "b">>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<0>>)),
    ?assertEqual({error, 'invalid-username-encoding'}, LookUp(<<"a=2C", 0>>)),
    %% The authzid is decoded the same way.
    ?assertEqual(
        {error, 'invalid-username-encoding'},
        check_client_first_message(
            <<"n,a=x=y,n=user,r=abc">>,
            #{iteration_count => 4096, retrieve => fun(_) -> {error, not_found} end}
        )
    ),
    ?assertEqual(
        {error, 'invalid-username-encoding'},
        check_client_first_message(
            <<"n,a=x", 0, "y,n=user,r=abc">>,
            #{iteration_count => 4096, retrieve => fun(_) -> {error, not_found} end}
        )
    ),
    ?assertMatch(
        {ok, #{authzid := <<"x,y">>, username := <<"user">>}},
        sasl_auth_scram:parse_client_first_message(<<"n,a=x=2Cy,n=user,r=abc">>)
    ).

%% @doc The client escapes "," and "=" in the user name.
t_saslname_encode(_) ->
    Bare = fun(Username) ->
        <<"n,,", Bare/binary>> = client_first_message(Username),
        [<<"n=", Name/binary>>, <<"r=", _/binary>>] = binary:split(Bare, <<",">>, [global]),
        Name
    end,
    ?assertEqual(<<"plain">>, Bare(<<"plain">>)),
    ?assertEqual(<<"a=2Cb">>, Bare(<<"a,b">>)),
    ?assertEqual(<<"a=3Db">>, Bare(<<"a=b">>)),
    ?assertEqual(<<"a=3D2Cb">>, Bare(<<"a=2Cb">>)),
    ?assertEqual(<<"=3D=2C=3D">>, Bare(<<"=,=">>)),
    ?assertEqual(<<"a=2Cb">>, Bare("a,b")).

%% @doc A user whose name has "," and "=" authenticates with the client and server of this module.
t_scram_saslname(_) ->
    Username = <<"a,b=c">>,
    Password = <<"public">>,
    IterationCount = 4096,
    Algorithm = sha256,
    {StoredKey, ServerKey, Salt} = generate_authentication_info(Password, #{
        algorithm => Algorithm, iteration_count => IterationCount
    }),
    RetrieveFun = fun
        (User) when User =:= Username ->
            {ok, #{stored_key => StoredKey, server_key => ServerKey, salt => Salt}};
        (_) ->
            {error, not_found}
    end,
    ClientFirstMessage = client_first_message(Username),
    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{iteration_count => IterationCount, retrieve => RetrieveFun}
        ),
    {continue, ClientFinalMessage, ClientCache} =
        check_server_first_message(
            ServerFirstMessage,
            #{
                client_first_message => ClientFirstMessage,
                password => Password,
                algorithm => Algorithm
            }
        ),
    {ok, ServerFinalMessage} =
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        ),
    ok = check_server_final_message(
        ServerFinalMessage, ClientCache#{algorithm => Algorithm}
    ).

%% @doc interop test with python
t_interop_python_client(Config) ->
    process_flag(trap_exit, true),
    Username = <<"user">>,
    Password = <<"123456">>,
    Algorithm = sha256,
    IterationCount = 4096,
    PortProgram = string:trim(os:cmd("which python3")),
    PyScript = ?config(bin_dir, Config) ++ "/client.py",
    PortOpenArgs = [PyScript, Username, Password, "SCRAM-SHA-256"],

    {StoredKey, ServerKey, Salt} =
        generate_authentication_info(Password, #{
            algorithm => Algorithm,
            iteration_count => IterationCount
        }),

    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    Port = open_port({spawn_executable, PortProgram}, [
        {line, 1024},
        {args, PortOpenArgs},
        use_stdio,
        binary
    ]),

    ClientFirstMessage = recv_from_port(Port),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    send_to_port(Port, ServerFirstMessage),
    ClientFinalMessage = recv_from_port(Port),
    {ok, ServerFinalMessage} =
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        ),
    send_to_port(Port, ServerFinalMessage),
    ?assertEqual(<<"AUTH OK">>, recv_from_port(Port)),
    erlang:port_close(Port).

%% @doc interop test with python, with "," and "=" in the user name, which the client escapes
t_interop_python_client_saslname(Config) ->
    process_flag(trap_exit, true),
    Username = <<"a,b=c">>,
    Password = <<"123456">>,
    Algorithm = sha256,
    IterationCount = 4096,
    PortProgram = string:trim(os:cmd("which python3")),
    PyScript = ?config(bin_dir, Config) ++ "/client.py",
    PortOpenArgs = [PyScript, Username, Password, "SCRAM-SHA-256"],
    {StoredKey, ServerKey, Salt} =
        generate_authentication_info(Password, #{
            algorithm => Algorithm,
            iteration_count => IterationCount
        }),
    RetrieveFun = fun
        (User) when User =:= Username ->
            {ok, #{stored_key => StoredKey, server_key => ServerKey, salt => Salt}};
        (_) ->
            {error, not_found}
    end,
    Port = open_port({spawn_executable, PortProgram}, [
        {line, 1024},
        {args, PortOpenArgs},
        use_stdio,
        binary
    ]),
    ClientFirstMessage = recv_from_port(Port),
    ?assertMatch(<<"n,,n=a=2Cb=3Dc,r=", _/binary>>, ClientFirstMessage),
    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),
    send_to_port(Port, ServerFirstMessage),
    ClientFinalMessage = recv_from_port(Port),
    {ok, ServerFinalMessage} =
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        ),
    send_to_port(Port, ServerFinalMessage),
    ?assertEqual(<<"AUTH OK">>, recv_from_port(Port)),
    erlang:port_close(Port).

%% @doc interop negtive-test with python script
t_interop_python_client_password_mismatch(Config) ->
    process_flag(trap_exit, true),
    Username = <<"user">>,
    Password = <<"123456">>,
    Algorithm = sha512,
    IterationCount = 4096,
    PortProgram = string:trim(os:cmd("which python3")),
    PyScript = ?config(bin_dir, Config) ++ "/client.py",
    ClientPassword = <<"234567">>,
    PortOpenArgs = [PyScript, Username, ClientPassword, "SCRAM-SHA-512"],

    {StoredKey, ServerKey, Salt} =
        generate_authentication_info(Password, #{
            algorithm => Algorithm,
            iteration_count => IterationCount
        }),

    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    Port = open_port({spawn_executable, PortProgram}, [
        {line, 1024},
        {args, PortOpenArgs},
        use_stdio,
        binary
    ]),

    ClientFirstMessage = recv_from_port(Port),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    send_to_port(Port, ServerFirstMessage),
    ClientFinalMessage = recv_from_port(Port),

    %% THEN: validation failed
    ?assertEqual(
        {error, 'other-error'},
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        )
    ),
    send_to_port(Port, <<"stop">>),
    erlang:port_close(Port).

t_interop_python_client_algo_mismatch(Config) ->
    process_flag(trap_exit, true),
    Username = <<"user">>,
    Password = <<"123456">>,
    Algorithm = sha256,
    IterationCount = 4096,
    PortProgram = string:trim(os:cmd("which python3")),
    PyScript = ?config(bin_dir, Config) ++ "/client.py",
    ClientPassword = <<"234567">>,
    PortOpenArgs = [PyScript, Username, ClientPassword, "SCRAM-SHA-512"],

    {StoredKey, ServerKey, Salt} =
        generate_authentication_info(Password, #{
            algorithm => Algorithm,
            iteration_count => IterationCount
        }),

    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    Port = open_port({spawn_executable, PortProgram}, [
        {line, 1024},
        {args, PortOpenArgs},
        use_stdio,
        binary
    ]),

    ClientFirstMessage = recv_from_port(Port),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    send_to_port(Port, ServerFirstMessage),
    ClientFinalMessage = recv_from_port(Port),

    %% THEN: validation failed
    ?assertEqual(
        {error, 'bad-client-proof'},
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        )
    ),
    send_to_port(Port, <<"stop">>),
    erlang:port_close(Port).

%% @doc interop test with kpro_scram
t_interop_kpro_scram(_) ->
    load_kpro_scram(),
    Username = <<"user_kpro">>,
    Password = <<"kprokafka">>,
    Algorithm = sha256,
    IterationCount = 4096,
    {StoredKey, ServerKey, Salt} = generate_authentication_info(Password, #{
        algorithm => Algorithm, iteration_count => IterationCount
    }),

    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    Ctx = kpro_scram:init(sha256, Username, Password),
    ClientFirstMessage = kpro_scram:first(Ctx),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    Ctx1 = kpro_scram:parse(Ctx, ServerFirstMessage),

    ClientFinalMessage = kpro_scram:final(Ctx1),
    {ok, ServerFinalMessage} =
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        ),
    ?assertEqual(ok, kpro_scram:validate(Ctx1, ServerFinalMessage)).

%% @doc interop test with kpro_scram, negtive
t_interop_kpro_scram_neg(_) ->
    load_kpro_scram(),
    Username = <<"user_kpro">>,
    %% WHEN:  Client & Server using different password
    Password = <<"kprokafka">>,
    KproPassword = <<"prokafkak">>,
    Algorithm = sha256,
    IterationCount = 4096,
    {StoredKey, ServerKey, Salt} = generate_authentication_info(Password, #{
        algorithm => Algorithm, iteration_count => IterationCount
    }),

    RetrieveFun = fun(_) ->
        {ok, #{
            stored_key => StoredKey,
            server_key => ServerKey,
            salt => Salt
        }}
    end,

    Ctx = kpro_scram:init(sha256, Username, KproPassword),
    ClientFirstMessage = kpro_scram:first(Ctx),

    {continue, ServerFirstMessage, ServerCache} =
        check_client_first_message(
            ClientFirstMessage,
            #{
                iteration_count => IterationCount,
                retrieve => RetrieveFun
            }
        ),

    Ctx1 = kpro_scram:parse(Ctx, ServerFirstMessage),

    ClientFinalMessage = kpro_scram:final(Ctx1),

    %% THEN: validation failed
    ?assertEqual(
        {error, 'other-error'},
        check_client_final_message(
            ClientFinalMessage, ServerCache#{algorithm => Algorithm}
        )
    ).

%% helpers
recv_from_port(Port) ->
    receive
        {Port, {data, {eol, Data}}} ->
            ct:pal("recv from Port: ~p", [Data]),
            Data;
        {Port, Unsupp} ->
            ct:fail("recv from Port but unsupported data: ~p", [Unsupp])
    after 10000 ->
        ct:fail("failed to recv from Port")
    end.

send_to_port(Port, RawData) when is_binary(RawData) ->
    ct:pal("sent to Port: ~p", [RawData]),
    Port ! {self(), {command, <<RawData/binary, "\n">>}}.

load_kpro_scram() ->
    {ok, {{"HTTP/1.1", 200, "OK"}, _Hdrs, Body}} =
        httpc:request(
            "https://raw.githubusercontent.com/kafka4beam/kafka_protocol/master/src/kpro_scram.erl"
        ),
    file:write_file("/tmp/kpro_scram.erl", Body),
    {ok, kpro_scram} = c:nc("/tmp/kpro_scram.erl").

generate_authentication_info(Password, Opts) ->
    sasl_auth_scram:generate_authentication_info(Password, Opts).

client_first_message(Username) ->
    sasl_auth_scram:client_first_message(Username).

check_client_first_message(Msg, Opts) ->
    sasl_auth_scram:check_client_first_message(Msg, Opts).

check_client_final_message(Msg, Opts) ->
    sasl_auth_scram:check_client_final_message(Msg, Opts).

check_server_first_message(Msg, Opts) ->
    sasl_auth_scram:check_server_first_message(Msg, Opts).

check_server_final_message(Msg, Opts) ->
    sasl_auth_scram:check_server_final_message(Msg, Opts).
