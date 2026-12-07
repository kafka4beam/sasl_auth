-module(sasl_auth_SUITE).

-compile(export_all).
-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

all() ->
    [
        default_keytab_test,
        kinit_test,
        simple_test,
        closed_connections_test,
        owner_exit_test,
        server_username_without_authzid_test,
        server_username_different_authzid_test,
        server_username_options_test,
        server_username_enabled_test,
        server_username_disabled_test,
        server_empty_options_test,
        server_username_not_controlling_process_test,
        custom_ccname,
        kinit_keytab_fail_test,
        kinit_invalid_principal_test,
        concurrency_test,
        delay_run,
        concurrency_delay_run_test,
        sasl_client_step_invalid_state_test,
        sasl_client_fail_to_start_test,
        validate_client_start,
        sasl_client_step_invalid_token_test
    ].

init_per_suite(Config) ->
    UserKeyTab = get_env(user_keytab, "SASL_AUTH_TEST_KEY_TAB"),
    UserRealm = get_env(user_realm, "SASL_AUTH_TEST_REALM"),
    UserPrincipal = get_env(user_principal, "SASL_AUTH_TEST_PRINCIPAL"),
    ServerHost = get_env(server_host, "SASL_AUTH_TEST_SERVER_HOST"),
    ServiceKeyTab = get_env(service_keytab, "SASL_AUTH_KAFKA_KEY_TAB"),
    ServiceName = get_env(service_principal, "SASL_AUTH_KAFKA_PRINCIPAL"),
    Service = {service, <<"kafka">>},
    [
        UserKeyTab,
        UserPrincipal,
        ServerHost,
        UserRealm,
        ServiceKeyTab,
        ServiceName,
        Service
        | Config
    ].

end_per_suite(_Config) ->
    ok.

init_per_testcase(Case, Config) ->
    ClientKeyTab = ?config(user_keytab, Config),
    ClientPrincipal = ?config(user_principal, Config),
    case Case of
        custom_ccname ->
            ok = sasl_auth:kinit(ClientKeyTab, ClientPrincipal, "MEMORY:custom_ccname");
        _ ->
            ok = sasl_auth:kinit(ClientKeyTab, ClientPrincipal)
    end,
    Config.

default_keytab_test(_Config) ->
    ?assertMatch(<<"FILE:", _/binary>>, sasl_auth:krb5_kt_default_name()).

kinit_test(Config) ->
    KeyTab = ?config(user_keytab, Config),
    Principal = ?config(user_principal, Config),
    ok = sasl_auth:kinit(KeyTab, Principal).

simple_test(Config) ->
    client_server_interaction(Config).

%% Closing twice is allowed. Other operations on a closed handle report an error.
closed_connections_test(Config) ->
    {ok, Server} = setup_default_service(Config),
    ok = sasl_auth:server_done(Server),
    ServerClosed = sasl_auth:server_step(Server, <<>>),
    ?assertMatch({error, {sasl_badparam, _}}, ServerClosed),
    ?assertEqual(ServerClosed, sasl_auth:server_start(Server, <<>>)),
    ok = sasl_auth:server_done(Server),

    {ok, Client} = setup_default_client(Config),
    ok = sasl_auth:client_done(Client),
    ?assertMatch({error, {sasl_badparam, _}}, sasl_auth:client_listmech(Client)),
    ?assertMatch({error, {sasl_badparam, _}}, sasl_auth:client_start(Client)),
    ?assertMatch({error, {sasl_badparam, _}}, sasl_auth:client_step(Client, <<>>)),
    ok = sasl_auth:client_done(Client).

%% A fresh GSSAPI exchange succeeds after the sole owner of two open handles dies.
owner_exit_test(Config) ->
    Parent = self(),
    {Owner, Ref} = spawn_monitor(fun() ->
        {ok, Client} = setup_default_client(Config),
        {ok, Server} = setup_default_service(Config),
        %% Keep both handles reachable only from this process until it exits.
        put(connections, {Client, Server}),
        Parent ! {self(), ready},
        receive
            stop -> ok
        end
    end),
    try
        receive
            {Owner, ready} -> exit(Owner, kill);
            {'DOWN', Ref, process, Owner, Reason} -> ct:fail({setup_failed, Reason})
        after 5000 -> ct:fail(owner_setup_timeout)
        end,
        receive
            {'DOWN', Ref, process, Owner, killed} -> ok
        after 5000 -> ct:fail(owner_exit_timeout)
        end
    after
        exit(Owner, kill)
    end,
    %% Server setup in the owner replaced the client credentials in the shared cache.
    ok = sasl_auth:kinit(?config(user_keytab, Config), ?config(user_principal, Config)),
    client_server_interaction(Config).

%% An omitted authorization identity uses the canonical name of the authenticated client.
server_username_without_authzid_test(Config) ->
    client_server_interaction([{options, #{return_username => true}}, {authzid, <<>>} | Config]).

%% The default Cyrus policy rejects a different requested authorization identity.
server_username_different_authzid_test(Config) ->
    client_server_interaction([
        {options, #{return_username => true}}, {authzid, <<"other-user">>} | Config
    ]).

%% An opted-in server receives the canonical username with its final token.
server_username_enabled_test(Config) ->
    client_server_interaction([{options, #{return_username => true}} | Config]).

%% Explicitly disabling the option preserves the original two-element result.
server_username_disabled_test(Config) ->
    client_server_interaction([{options, #{return_username => false}} | Config]).

%% An empty options map uses the same result shape as server_new/3.
server_empty_options_test(Config) ->
    client_server_interaction([{options, #{}} | Config]).

%% Reject unknown options and non-boolean return_username values at setup.
server_username_options_test(_Config) ->
    ?assertError(
        badarg, sasl_auth:server_new("service", "principal", <<>>, #{return_username => 1})
    ),
    ?assertError(badarg, sasl_auth:server_new("service", "principal", <<>>, #{unknown => true})).

%% Only the owner can start authentication, even on a closed handle.
server_username_not_controlling_process_test(Config) ->
    {ok, SrvConn} = setup_default_service(Config),
    assert_not_controlling_process(SrvConn),
    ok = sasl_auth:server_done(SrvConn),
    assert_not_controlling_process(SrvConn).

assert_not_controlling_process(SrvConn) ->
    {Pid, Ref} = spawn_monitor(fun() -> sasl_auth:server_start(SrvConn, <<>>) end),
    receive
        {'DOWN', Ref, process, Pid, {not_controlling_process, _}} -> ok;
        {'DOWN', Ref, process, Pid, Reason} -> ct:fail({unexpected_exit, Reason})
    after 5000 -> ct:fail(timeout)
    end.

custom_ccname(Config) ->
    client_server_interaction(Config).

client_server_interaction(Config) ->
    {ok, CliConn} = setup_default_client(Config),
    {ok, [_ | _]} = sasl_auth:client_listmech(CliConn),
    {ok, {sasl_continue, ClientToken}} = sasl_auth:client_start(CliConn),
    {ok, SrvConn} = setup_default_service(Config),
    {ok, {sasl_continue, ServerToken}} = sasl_auth:server_start(SrvConn, ClientToken),
    {ok, {sasl_continue, ClientToken1}} = sasl_auth:client_step(CliConn, ServerToken),
    {ok, {sasl_continue, ServerToken2}} = sasl_auth:server_step(SrvConn, ClientToken1),
    {ok, {sasl_ok, ClientToken2}} = sasl_auth:client_step(CliConn, ServerToken2),
    case proplists:get_value(authzid, Config) of
        <<"other-user">> ->
            ?assertMatch({error, {sasl_badauth, _}}, sasl_auth:server_step(SrvConn, ClientToken2));
        _ ->
            Options = proplists:get_value(options, Config, #{}),
            Expected =
                case maps:get(return_username, Options, false) of
                    true ->
                        [User | _] = binary:split(?config(user_principal, Config), <<"@">>),
                        {sasl_ok, <<>>, User};
                    false ->
                        {sasl_ok, <<>>}
                end,
            ?assertEqual({ok, Expected}, sasl_auth:server_step(SrvConn, ClientToken2))
    end,
    ok = sasl_auth:server_done(SrvConn),
    ok = sasl_auth:client_done(CliConn),
    ok.

delay_run(Config) ->
    {ok, State} = setup_default_client(Config),
    timer:sleep(rand:uniform(100)),
    {ok, [_ | _]} = sasl_auth:client_listmech(State),
    {ok, {sasl_continue, _Token}} = sasl_auth:client_start(State),
    _ = sasl_auth:client_step(State, <<"token">>).

kinit_keytab_fail_test(Config) ->
    Principal = ?config(user_principal, Config),
    Result = sasl_auth:kinit(<<"keytab">>, Principal),
    ?assertMatch({error, {<<"krb5_get_init_creds_keytab">>, _, _}}, Result).

kinit_invalid_principal_test(Config) ->
    KeyTab = ?config(user_keytab, Config),
    ?assertMatch({error, {<<"krb5_parse_name">>, _, _Msg}}, sasl_auth:kinit(KeyTab, <<"\\">>)).

sasl_client_fail_to_start_test(_) ->
    ?assertError(badarg, sasl_auth:client_start(make_ref())).

validate_client_start(Config) ->
    {ok, State} = setup_default_client(Config),
    {ok, {sasl_continue, Token}} = sasl_auth:client_start(State),
    ?assert(is_binary(Token)).

sasl_client_step_invalid_state_test(Config) ->
    {ok, _State} = setup_default_client(Config),
    ?assertError(badarg, sasl_auth:client_step(make_ref(), list_to_binary("Token"))).

sasl_client_step_invalid_token_test(Config) ->
    {ok, State} = setup_default_client(Config),
    Result = sasl_auth:client_step(State, list_to_binary("Token")),
    ?assertMatch({error, {sass_nomech, <<"No MECH set">>}}, Result).

concurrency_test(Config) ->
    NumTimes = lists:seq(1, 100),
    Self = self(),
    Pids = [spawn(fun() -> do_run(Self, Config) end) || _ <- NumTimes],
    Results = await_results(Pids, []),
    OrigLength = length(Results),
    %% There should be no duplicate references.
    NewLength = length(lists:usort(Results)),
    ?assertMatch(OrigLength, NewLength).

%% This may be redundant now per the above test
concurrency_delay_run_test(Config) ->
    [spawn(fun() -> delay_run(Config) end) || _ <- lists:seq(1, 10)].

%% Helpers

do_run(Pid, Config) ->
    {ok, State} = setup_default_client(Config),
    {ok, [_ | _]} = sasl_auth:client_listmech(State),
    %UniqueMechs = lists:usort(AvailableMechs),
    %?assertMatch([<<"ANONYMOUS">>,<<"EXTERNAL">>,<<"GS2-KRB5">>,<<"GSS-SPNEGO">>,<<"GSSAPI">>], UniqueMechs),
    {ok, {_, Token}} = sasl_auth:client_start(State),
    {error, {sasl_fail, _}} = sasl_auth:client_step(State, <<"token">>),
    timer:sleep(rand:uniform(100)),
    Pid ! {self(), #{state => State, token => Token}},
    ok.

await_results([], Acc) ->
    Acc;
await_results([Worker | Pids], Acc) ->
    receive
        {Worker, Result} ->
            await_results(Pids, [Result | Acc])
    after 5000 -> error
    end.

setup_default_client(Config) ->
    Principal = ?config(user_principal, Config),
    Host = ?config(server_host, Config),
    Service = ?config(service, Config),
    [User | _] = binary:split(Principal, <<"@">>),
    Authzid = proplists:get_value(authzid, Config, User),
    sasl_auth:client_new(Service, Host, Principal, Authzid).

setup_default_service(Config) ->
    Service = ?config(service, Config),
    ServiceKeyTab = ?config(service_keytab, Config),
    ServicePrincipal = ?config(service_principal, Config),
    Host = ?config(server_host, Config),
    ok = sasl_auth:kinit(ServiceKeyTab, ServicePrincipal),
    case proplists:get_value(options, Config) of
        undefined -> sasl_auth:server_new(Service, ServicePrincipal, Host);
        Opts -> sasl_auth:server_new(Service, ServicePrincipal, Host, Opts)
    end.

get_env(Key, Env) ->
    case list_to_binary(os:getenv(Env, "")) of
        <<"">> -> ct:fail(<<"Environment variable not set: ", (list_to_binary(Key))/binary>>);
        Value -> {Key, Value}
    end.
