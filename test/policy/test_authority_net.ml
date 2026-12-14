let () = Mirage_crypto_rng_unix.use_default ()

module Authority = Eio_policy.Authority
module Error = Eio_policy.Error
module Policy = Eio_policy.Policy
module Policy_net = Eio_policy.Policy_net

let kind_testable =
  Alcotest.testable (fun ppf kind -> Format.pp_print_string ppf (Error.kind_to_string kind)) ( = )

let origin_testable =
  Alcotest.testable
    (fun ppf origin -> Format.pp_print_string ppf (Error.origin_to_string origin))
    ( = )

exception Simulated of Eio.Net.Sockaddr.stream

let eio_ip s = Eio.Net.Ipaddr.of_raw (Ipaddr.to_octets (Ipaddr.of_string_exn s))

let make_scripted_net ~dns =
  let queries = ref [] in
  let connects = ref [] in
  let module M = struct
    type t = unit
    type tag = [ `Generic ]

    let unusable () = raise (Eio.Net.err Eio.Net.Invalid_option)

    let listen () ~reuse_addr:_ ~reuse_port:_ ~backlog:_ ~sw:_ _addr = unusable ()

    let connect () ~bind_to:_ ~options:_ ~sw:_ addr =
      connects := addr :: !connects;
      raise (Simulated addr)

    let datagram_socket () ~reuse_addr:_ ~reuse_port:_ ~sw:_ _addr = unusable ()

    let getaddrinfo () ~service host =
      queries := (host, service) :: !queries;
      let port = match int_of_string_opt service with Some p -> p | None -> 0 in
      match List.assoc_opt host dns with
      | None -> []
      | Some ips -> List.map (fun ip -> `Tcp (eio_ip ip, port)) ips

    let getnameinfo () _addr = ("scripted.test", "0")
  end in
  let net = Eio.Resource.T ((), Eio.Net.Pi.network (module M)) in
  (net, queries, connects)

let test_dns_pinning_and_ssrf () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dns =
    [
      ("public.example", [ "93.184.216.34" ]);
      ("loopback.example", [ "127.0.0.1" ]);
      ("metadata.example", [ "169.254.169.254" ]);
      ("ula.example", [ "fd12:3456::1" ]);
      ("nat64.example", [ "64:ff9b::10.0.0.1" ]);
      ("nat64-local.example", [ "64:ff9b:1::a9fe:a9fe" ]);
      ("v4trans.example", [ "::ffff:0:7f00:1" ]);
    ]
  in
  let net, _queries, connects = make_scripted_net ~dns in
  let confinement =
    match Policy.with_public_web ~sw ~net ~max_response_bytes:4096 () with
    | Ok c -> c
    | Error err -> Alcotest.fail (Error.render err)
  in
  let grant = Authority.Net.of_confinement ~mono_clock:(Eio.Stdenv.mono_clock env) confinement in
  (match
     try
       ignore
         (Authority.Net.request grant
            {
              meth = `GET;
              uri = Uri.of_string "http://public.example/ok";
              headers = [];
              body = None;
            });
       `Returned
     with Simulated (`Tcp (ip, port)) -> `Dialed (ip, port)
   with
  | `Dialed (ip, port) ->
      Alcotest.(check int) "pinned port" 80 port;
      Alcotest.(check string) "pinned IP" (eio_ip "93.184.216.34" :> string) (ip :> string)
  | `Returned -> Alcotest.fail "expected connect to vetted public IP");
  let before = List.length !connects in
  List.iter
    (fun host ->
      match
        Authority.Net.request grant
          { meth = `GET; uri = Uri.of_string ("http://" ^ host ^ "/"); headers = []; body = None }
      with
      | Error err ->
          Alcotest.(check kind_testable) (host ^ " denied") Error.Denied (Error.kind err);
          Alcotest.(check origin_testable) (host ^ " local") Error.Local (Error.origin err);
          Alcotest.(check bool) (host ^ " not retryable") false (Error.is_retryable err)
      | Ok _ -> Alcotest.failf "%s must be denied" host)
    [
      "loopback.example";
      "metadata.example";
      "ula.example";
      "nat64.example";
      "nat64-local.example";
      "v4trans.example";
    ];
  Alcotest.(check int) "zero connects for refused targets" before (List.length !connects)

let test_composable_rules () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dns =
    [
      ("api.internal.example", [ "10.20.2.5" ]);
      ("blocked.internal.example", [ "10.20.2.6" ]);
      ("internal.example", [ "10.20.2.7" ]);
      ("denied-ip.internal.example", [ "10.20.1.5" ]);
    ]
  in
  let net, queries, _connects = make_scripted_net ~dns in
  let allow_cidr = Result.get_ok (Policy.cidr_of_string "10.20.0.0/16") in
  let deny_cidr = Result.get_ok (Policy.cidr_of_string "10.20.1.0/24") in
  let rules =
    {
      (Policy.default_rules Policy.Deny_all) with
      schemes = [ `Https ];
      allow_hosts = [ Policy.Suffix "*.internal.example" ];
      deny_hosts = [ Policy.Exact "blocked.internal.example" ];
      allow_cidrs = [ allow_cidr ];
      deny_cidrs = [ deny_cidr ];
    }
  in
  let tls =
    match Ca_certs.authenticator () with
    | Ok auth -> Some { Policy.authenticator = Some auth; certificates = None }
    | Error _ -> None
  in
  let confinement =
    match Policy.with_rules ~sw ~net ?tls ~max_response_bytes:4096 rules with
    | Ok c -> c
    | Error err -> Alcotest.fail (Error.render err)
  in
  let grant = Authority.Net.of_confinement ~mono_clock:(Eio.Stdenv.mono_clock env) confinement in
  let q_before = List.length !queries in
  (match
     Authority.Net.request grant
       {
         meth = `GET;
         uri = Uri.of_string "http://api.internal.example/";
         headers = [];
         body = None;
       }
   with
  | Error err ->
      Alcotest.(check kind_testable) "https-only denies http" Error.Denied (Error.kind err)
  | Ok _ -> Alcotest.fail "http must be denied");
  (match
     Authority.Net.request grant
       { meth = `GET; uri = Uri.of_string "https://internal.example/"; headers = []; body = None }
   with
  | Error err ->
      Alcotest.(check kind_testable) "suffix does not match apex" Error.Denied (Error.kind err)
  | Ok _ -> Alcotest.fail "apex must not match Suffix");
  (match
     Authority.Net.request grant
       {
         meth = `GET;
         uri = Uri.of_string "https://blocked.internal.example/";
         headers = [];
         body = None;
       }
   with
  | Error err -> Alcotest.(check kind_testable) "deny_hosts wins" Error.Denied (Error.kind err)
  | Ok _ -> Alcotest.fail "deny_hosts must win");
  Alcotest.(check int) "preflight refusals emit zero DNS queries" q_before (List.length !queries);
  (match
     Authority.Net.request grant
       {
         meth = `GET;
         uri = Uri.of_string "https://denied-ip.internal.example/";
         headers = [];
         body = None;
       }
   with
  | Error err ->
      Alcotest.(check kind_testable) "deny_cidrs beats allow_cidrs" Error.Denied (Error.kind err)
  | Ok _ -> Alcotest.fail "deny_cidrs must beat allow_cidrs");
  match
    try
      ignore
        (Authority.Net.request grant
           {
             meth = `GET;
             uri = Uri.of_string "https://api.internal.example/";
             headers = [];
             body = None;
           });
      `Returned
    with Simulated (`Tcp (_ip, port)) -> `Dialed port
  with
  | `Dialed port -> Alcotest.(check int) "allowed suffix + cidr connects" 443 port
  | `Returned -> Alcotest.fail "expected connect for allowed host/cidr"

let start_server ~sw ~net handler =
  let socket = Eio.Net.listen ~backlog:16 ~sw net (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port =
    match Eio.Net.listening_addr socket with
    | `Tcp (_, port) -> port
    | _ -> Alcotest.fail "expected tcp listening addr"
  in
  let stop, fill_stop = Eio.Promise.create () in
  let stopped, fill_stopped = Eio.Promise.create () in
  let server = Cohttp_eio.Server.make ~callback:handler () in
  Eio.Fiber.fork ~sw (fun () ->
      Fun.protect
        ~finally:(fun () -> Eio.Promise.resolve fill_stopped ())
        (fun () -> Cohttp_eio.Server.run ~stop ~on_error:(fun _ -> ()) socket server));
  ( port,
    fun () ->
      Eio.Promise.resolve fill_stop ();
      Eio.Promise.await stopped )

let test_stream_redirects_and_concurrency () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let net = Eio.Stdenv.net env in
  let mono_clock = Eio.Stdenv.mono_clock env in
  let clock = Eio.Stdenv.clock env in
  let seen_auth_b = ref None in
  let in_flight = Atomic.make 0 in
  let max_seen = Atomic.make 0 in
  let port_b, stop_b =
    start_server ~sw ~net (fun _conn req _body ->
        seen_auth_b := Http.Header.get (Http.Request.headers req) "authorization";
        Cohttp_eio.Server.respond_string ~status:`OK ~body:"landed-b" ())
  in
  let port_a, stop_a =
    start_server ~sw ~net (fun _conn req _body ->
        match Http.Request.resource req with
        | "/stream" -> Cohttp_eio.Server.respond_string ~status:`OK ~body:"0123456789abcdef" ()
        | "/redir-cross" ->
            let headers =
              Http.Header.of_list
                [ ("location", Printf.sprintf "http://127.0.0.1:%d/final" port_b) ]
            in
            Cohttp_eio.Server.respond_string ~headers ~status:`Found ~body:"" ()
        | "/redir-loop" ->
            let headers = Http.Header.of_list [ ("location", "/redir-loop") ] in
            Cohttp_eio.Server.respond_string ~headers ~status:`Found ~body:"" ()
        | "/slow" ->
            let cur = Atomic.fetch_and_add in_flight 1 + 1 in
            if cur > Atomic.get max_seen then Atomic.set max_seen cur;
            Eio.Time.sleep clock 0.05;
            ignore (Atomic.fetch_and_add in_flight (-1));
            Cohttp_eio.Server.respond_string ~status:`OK ~body:"slow-ok" ()
        | _ -> Cohttp_eio.Server.respond_string ~status:`Not_found ~body:"nope" ())
  in
  Fun.protect
    ~finally:(fun () ->
      stop_a ();
      stop_b ())
    (fun () ->
      let endpoints =
        [
          { Policy.scheme = `Http; host = "127.0.0.1"; port = Some port_a };
          { Policy.scheme = `Http; host = "127.0.0.1"; port = Some port_b };
        ]
      in
      let confinement =
        Result.get_ok (Policy.with_endpoints ~sw ~net ~max_response_bytes:1024 endpoints)
      in
      let grant = Authority.Net.of_confinement ~mono_clock confinement in
      (match
         Authority.Net.request_stream ~max_response_bytes:16 grant
           {
             meth = `GET;
             uri = Uri.of_string (Printf.sprintf "http://127.0.0.1:%d/stream" port_a);
             headers = [];
             body = None;
           }
           ~on_response:(fun head flow ->
             Alcotest.(check int) "stream status" 200 head.status;
             Eio.Buf_read.(take_all (of_flow flow ~max_size:64)))
       with
      | Ok body -> Alcotest.(check string) "streamed body" "0123456789abcdef" body
      | Error err -> Alcotest.fail (Error.render err));
      (match
         Authority.Net.request_stream ~max_response_bytes:8 grant
           {
             meth = `GET;
             uri = Uri.of_string (Printf.sprintf "http://127.0.0.1:%d/stream" port_a);
             headers = [];
             body = None;
           }
           ~on_response:(fun _head flow -> Eio.Buf_read.(take_all (of_flow flow ~max_size:64)))
       with
      | Error err ->
          Alcotest.(check kind_testable) "stream cap denied" Error.Denied (Error.kind err)
      | Ok _ -> Alcotest.fail "stream cap must refuse");
      (match
         Authority.Net.request_following_redirects ~max_redirects:3 grant
           {
             meth = `POST;
             uri = Uri.of_string (Printf.sprintf "http://127.0.0.1:%d/redir-cross" port_a);
             headers = [ ("Authorization", "Bearer secret"); ("Cookie", "sid=1") ];
             body = Some "payload";
           }
       with
      | Ok resp ->
          Alcotest.(check int) "followed status" 200 resp.status;
          Alcotest.(check string) "followed body" "landed-b" resp.body;
          Alcotest.(check (option string)) "Authorization stripped cross-origin" None !seen_auth_b
      | Error err -> Alcotest.fail (Error.render err));
      (match
         Authority.Net.request_following_redirects ~max_redirects:2 grant
           {
             meth = `GET;
             uri = Uri.of_string (Printf.sprintf "http://127.0.0.1:%d/redir-loop" port_a);
             headers = [];
             body = None;
           }
       with
      | Error err ->
          Alcotest.(check kind_testable) "redirect loop denied" Error.Denied (Error.kind err)
      | Ok _ -> Alcotest.fail "redirect loop must be denied");
      let limited = Result.get_ok (Authority.with_max_concurrent 1 grant) in
      let slow_req =
        {
          Policy_net.meth = `GET;
          uri = Uri.of_string (Printf.sprintf "http://127.0.0.1:%d/slow" port_a);
          headers = [];
          body = None;
        }
      in
      Eio.Fiber.both
        (fun () -> ignore (Authority.Net.request limited slow_req))
        (fun () -> ignore (Authority.Net.request limited slow_req));
      Alcotest.(check int) "max_concurrent=1 serialized requests" 1 (Atomic.get max_seen))

let test_request_ceiling_and_pem_helpers () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let net, _queries, _connects = make_scripted_net ~dns:[ ("api.example", [ "93.184.216.34" ]) ] in
  let clock = Eio.Stdenv.clock env in
  (match Policy.endpoint_of_uri (Uri.of_string "HTTPS://api.example/v1") with
  | Ok ep ->
      Alcotest.(check bool) "uppercase scheme normalized" true (ep.scheme = `Https);
      Alcotest.(check string) "host" "api.example" ep.host;
      Alcotest.(check (option int)) "default https port" (Some 443) ep.port
  | Error err -> Alcotest.fail (Error.render err));
  (match Policy.endpoint_of_uri (Uri.of_string ("https://" ^ String.make 64 'a' ^ "/x")) with
  | Error err ->
      Alcotest.(check kind_testable) "overlong label invalid" Error.Invalid (Error.kind err)
  | Ok _ -> Alcotest.fail "overlong host label must fail");
  (match Policy.with_public_web ~sw ~net ~max_request_bytes:0 ~max_response_bytes:4096 () with
  | Error err ->
      Alcotest.(check kind_testable) "zero max_request_bytes" Error.Invalid (Error.kind err)
  | Ok _ -> Alcotest.fail "zero max_request_bytes must fail");
  (match
     Policy.with_public_web ~sw ~net
       ~max_request_bytes:(Policy.max_configurable_request_bytes + 1)
       ~max_response_bytes:4096 ()
   with
  | Error err ->
      Alcotest.(check kind_testable) "over-max max_request_bytes" Error.Invalid (Error.kind err)
  | Ok _ -> Alcotest.fail "over-max max_request_bytes must fail");
  let small_grant =
    Policy.with_public_web ~sw ~net ~max_request_bytes:16 ~max_response_bytes:4096 ()
    |> Result.get_ok
    |> Authority.Net.of_confinement ~mono_clock:(Eio.Stdenv.mono_clock env)
  in
  (match
     Authority.Net.request small_grant
       {
         meth = `POST;
         uri = Uri.of_string "http://api.example/upload";
         headers = [];
         body = Some (String.make 32 'x');
       }
   with
  | Error err ->
      Alcotest.(check kind_testable) "body over cap invalid" Error.Invalid (Error.kind err);
      Alcotest.(check origin_testable) "body over cap local" Error.Local (Error.origin err);
      Alcotest.(check bool) "body over cap not retryable" false (Error.is_retryable err)
  | Ok _ -> Alcotest.fail "body over cap must be rejected");
  (match Policy.authenticator_of_pem ~clock "not a pem" with
  | Error err -> Alcotest.(check kind_testable) "invalid CA pem" Error.Invalid (Error.kind err)
  | Ok _ -> Alcotest.fail "invalid CA pem must fail");
  (match Policy.authenticator_of_pem ~clock "" with
  | Error err -> Alcotest.(check kind_testable) "empty CA pem" Error.Invalid (Error.kind err)
  | Ok _ -> Alcotest.fail "empty CA pem must fail");
  match Policy.own_cert_of_pem ~cert_pem:"not a cert" ~key_pem:"not a key" with
  | Error err -> Alcotest.(check kind_testable) "invalid client pem" Error.Invalid (Error.kind err)
  | Ok _ -> Alcotest.fail "invalid client pem must fail"

let () =
  Alcotest.run "eio-policy/net"
    [
      ( "net",
        [
          Alcotest.test_case "DNS pinning and SSRF refusal" `Quick test_dns_pinning_and_ssrf;
          Alcotest.test_case "composable egress rules" `Quick test_composable_rules;
          Alcotest.test_case "streaming, redirects, and concurrency ceiling" `Quick
            test_stream_redirects_and_concurrency;
          Alcotest.test_case "request ceiling and PEM helpers" `Quick
            test_request_ceiling_and_pem_helpers;
        ] );
    ]
