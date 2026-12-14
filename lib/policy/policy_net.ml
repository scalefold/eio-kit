type method_ = [ `GET | `POST | `PUT | `PATCH | `DELETE | `HEAD ]

type request = {
  meth : method_;
  uri : Uri.t;
  headers : (string * string) list;
  body : string option;
}

type response = { status : int; headers : (string * string) list; body : string }

type response_head = { status : int; headers : (string * string) list }

type endpoint = { scheme : [ `Http | `Https ]; host : string; port : int option }

type destination = {
  scheme : [ `Http | `Https ];
  host : string;
  port : int;
  peer_name : [ `host ] Domain_name.t option;
  peer_ip : Ipaddr.t option;
}

type port_policy = Default_ports | Any_port

type cidr = V4 of Ipaddr.V4.Prefix.t | V6 of Ipaddr.V6.Prefix.t

type host_pattern = Exact of string | Suffix of string

type base_policy = Deny_all | Public_web | Private_web

type rules = {
  base : base_policy;
  port_policy : port_policy;
  schemes : [ `Http | `Https ] list;
  allow_endpoints : endpoint list;
  allow_hosts : host_pattern list;
  deny_hosts : host_pattern list;
  allow_cidrs : cidr list;
  deny_cidrs : cidr list;
}

type tls_options = {
  authenticator : X509.Authenticator.t option;
  certificates : Tls.Config.own_cert option;
}

module String_set = Set.Make (String)

module Destination_set = Set.Make (struct
  type t = [ `Http | `Https ] * string * int

  let compare (s1, h1, p1) (s2, h2, p2) =
    let c = compare s1 s2 in
    if c <> 0 then c
    else
      let c = String.compare h1 h2 in
      if c <> 0 then c else Int.compare p1 p2
end)

type compiled_hosts = { exact : String_set.t; suffixes : string list }

type compiled_rules = {
  base : base_policy;
  port_policy : port_policy;
  allow_http : bool;
  allow_https : bool;
  allow_endpoints : Destination_set.t;
  allow_hosts : compiled_hosts;
  deny_hosts : compiled_hosts;
  allow_cidrs : cidr list;
  deny_cidrs : cidr list;
}

type 'tag confinement = {
  net : 'tag Eio.Net.t;
  max_request_bytes : int;
  max_response_bytes : int;
  rules : compiled_rules;
  tls : Tls.Config.client option;
}

type t = T : 'tag confinement -> t

let default_max_request_bytes = 65_536
let max_configurable_request_bytes = 16_777_216
let default_max_response_bytes = 262_144
let max_configurable_response_bytes = 16_777_216
let default_operation_timeout_seconds = 15.

let max_request_headers = 64
let max_request_header_bytes = 8_192

let http_port = 80
let https_port = 443

let ( let* ) = Result.bind

exception Refusal of Error.t
exception Response_limit_exceeded

let refuse error = raise (Refusal error)

let scheme_port = function `Http -> http_port | `Https -> https_port
let scheme_name = function `Http -> "http" | `Https -> "https"

let default_rules base =
  {
    base;
    port_policy = Default_ports;
    schemes = [ `Http; `Https ];
    allow_endpoints = [];
    allow_hosts = [];
    deny_hosts = [];
    allow_cidrs = [];
    deny_cidrs = [];
  }

let cidr_of_string raw =
  let trimmed = String.trim raw in
  match Ipaddr.V4.Prefix.of_string trimmed with
  | Ok prefix -> Ok (V4 prefix)
  | Error _ -> (
      match Ipaddr.V6.Prefix.of_string trimmed with
      | Ok prefix -> Ok (V6 prefix)
      | Error _ ->
          Error
            (Error.make Error.Invalid
               ~message:
                 (Printf.sprintf "%s is not a valid IPv4 or IPv6 CIDR prefix" (Error.sanitize raw)))
      )

let mem_cidr cidr ip =
  match (cidr, ip) with
  | V4 prefix, Ipaddr.V4 addr -> Ipaddr.V4.Prefix.mem addr prefix
  | V6 prefix, Ipaddr.V6 addr -> Ipaddr.V6.Prefix.mem addr prefix
  | V4 _, Ipaddr.V6 _ | V6 _, Ipaddr.V4 _ -> false

(* Check IP literal before domain name: [Domain_name.of_string] accepts "127.0.0.1" as a hostname. *)
let host_rejected host =
  Error
    (Error.make Error.Invalid
       ~message:
         (Printf.sprintf
            "%s is neither a domain name nor an IP address, so it cannot be an endpoint or a \
             request target"
            (Error.sanitize host)))

let classify_host host =
  match Ipaddr.of_string host with
  | Ok ip -> Ok (None, Some ip)
  | Error _ -> (
      match Domain_name.of_string host with
      | Error _ -> host_rejected host
      | Ok raw -> (
          match Domain_name.host raw with
          | Ok name -> Ok (Some name, None)
          | Error _ -> host_rejected host))

let normalise_host raw =
  let trimmed = String.trim raw in
  let lower = String.lowercase_ascii trimmed in
  let length = String.length lower in
  let host =
    if length > 1 && lower.[length - 1] = '.' then String.sub lower 0 (length - 1) else lower
  in
  if host = "" then Error (Error.make Error.Invalid ~message:"a host is required")
  else if String.length host > 253 then
    Error (Error.make Error.Invalid ~message:"a host is longer than 253 characters")
  else if
    String.contains host '/' || String.contains host '@' || String.contains host '\\'
    || String.contains host ' '
  then Error (Error.make Error.Invalid ~message:"a host contains a character that is not in a host")
  else Ok host

let normalise_suffix raw =
  let trimmed = String.trim raw in
  let stripped =
    if String.starts_with ~prefix:"*." trimmed then String.sub trimmed 2 (String.length trimmed - 2)
    else if String.starts_with ~prefix:"." trimmed then
      String.sub trimmed 1 (String.length trimmed - 1)
    else trimmed
  in
  normalise_host stripped

let compile_host_patterns patterns =
  let rec walk exact suffixes = function
    | [] -> Ok { exact; suffixes = List.rev suffixes }
    | Exact raw :: rest ->
        let* host = normalise_host raw in
        walk (String_set.add host exact) suffixes rest
    | Suffix raw :: rest ->
        let* suf = normalise_suffix raw in
        walk exact (suf :: suffixes) rest
  in
  walk String_set.empty [] patterns

let matches_hosts compiled host =
  String_set.mem host compiled.exact
  || List.exists (fun suf -> String.ends_with ~suffix:("." ^ suf) host) compiled.suffixes

let normalise_endpoint (entry : endpoint) =
  let* host = normalise_host entry.host in
  let* port =
    match entry.port with
    | None -> Ok (scheme_port entry.scheme)
    | Some port when port <= 0 || port > 65_535 ->
        Error (Error.make Error.Invalid ~message:"an endpoint port is between 1 and 65535")
    | Some port -> Ok port
  in
  let* _peer_name, _peer_ip = classify_host host in
  Ok (entry.scheme, host, port)

let compile_endpoints endpoints =
  let rec walk seen = function
    | [] -> Ok seen
    | endpoint :: rest ->
        let* ((_scheme, host, port) as key) = normalise_endpoint endpoint in
        if Destination_set.mem key seen then
          Error
            (Error.make Error.Invalid
               ~message:
                 (Printf.sprintf "%s:%d is listed twice as an endpoint" (Error.sanitize host) port))
        else walk (Destination_set.add key seen) rest
  in
  walk Destination_set.empty endpoints

let scheme_of_uri uri =
  match Option.map String.lowercase_ascii (Uri.scheme uri) with
  | Some "http" -> Ok `Http
  | Some "https" -> Ok `Https
  | Some other ->
      Error
        (Error.make Error.Invalid
           ~message:
             (Printf.sprintf "%s is not a scheme this grant speaks; only http and https"
                (Error.sanitize other)))
  | None -> Error (Error.make Error.Invalid ~message:"an absolute http or https URI is required")

let port_of_uri uri scheme =
  match Uri.port uri with
  | None -> Ok (scheme_port scheme)
  | Some port when port <= 0 || port > 65_535 ->
      Error (Error.make Error.Invalid ~message:"the URI names a port outside 1..65535")
  | Some port -> Ok port

let endpoint_of_uri uri =
  let* scheme = scheme_of_uri uri in
  let* host =
    match Uri.host uri with
    | None | Some "" -> Error (Error.make Error.Invalid ~message:"the URI names no host")
    | Some host -> normalise_host host
  in
  let* _peer_name, _peer_ip = classify_host host in
  let* port = port_of_uri uri scheme in
  Ok { scheme; host; port = Some port }

let scheme_allowed rules = function `Http -> rules.allow_http | `Https -> rules.allow_https

let mode_name rules =
  match rules.base with
  | Public_web -> "public-web"
  | Private_web -> "private-web"
  | Deny_all -> "allowlist"

let decide_destination (t : 'tag confinement) uri =
  let* scheme = scheme_of_uri uri in
  let* host =
    match Uri.host uri with
    | None | Some "" -> Error (Error.make Error.Invalid ~message:"the URI names no host")
    | Some host -> normalise_host host
  in
  (* Refuse userinfo rather than forwarding or silently dropping credentials. *)
  let* () =
    match (Uri.user uri, Uri.password uri) with
    | None, None -> Ok ()
    | _ -> Error (Error.make Error.Invalid ~message:"userinfo in a URI is refused")
  in
  let* port = port_of_uri uri scheme in
  let* peer_name, peer_ip = classify_host host in
  let candidate = { scheme; host; port; peer_name; peer_ip } in
  let rules = t.rules in
  if not (scheme_allowed rules scheme) then
    Error
      (Error.make Error.Denied
         ~message:
           (Printf.sprintf "%s://%s:%d is refused: scheme %s is not permitted by this grant"
              (scheme_name scheme) (Error.sanitize host) port (scheme_name scheme)))
  else if matches_hosts rules.deny_hosts host then
    Error
      (Error.make Error.Denied
         ~message:
           (Printf.sprintf "%s://%s:%d is refused by the grant's host deny list"
              (scheme_name scheme) (Error.sanitize host) port))
  else
    let endpoint_matched = Destination_set.mem (scheme, host, port) rules.allow_endpoints in
    if endpoint_matched then Ok candidate
    else
      let host_allowed =
        match rules.base with
        | Public_web | Private_web -> true
        | Deny_all -> matches_hosts rules.allow_hosts host
      in
      if not host_allowed then
        Error
          (Error.make Error.Denied
             ~message:
               (Printf.sprintf "%s://%s:%d is not one of the destinations this grant allows"
                  (scheme_name scheme) (Error.sanitize host) port))
      else
        match rules.port_policy with
        | Default_ports when port <> scheme_port scheme ->
            Error
              (Error.make Error.Denied
                 ~message:
                   (Printf.sprintf
                      "%s://%s:%d is refused: the %s grant uses port %d for %s, and an explicit \
                       port needs an endpoint list or the any-port mode"
                      (scheme_name scheme) (Error.sanitize host) port (mode_name rules)
                      (scheme_port scheme) (scheme_name scheme)))
        | Default_ports | Any_port -> Ok candidate

(* RFC 6890 special-use, NAT64, and IPv4-translated ranges that [Ipaddr.is_global] treats as global. *)
let special_use : (string * int) list =
  [
    ("0.0.0.0", 8);
    ("128.0.0.0", 16);
    ("100.64.0.0", 10);
    ("192.0.0.0", 24);
    ("192.0.2.0", 24);
    ("198.18.0.0", 15);
    ("198.51.100.0", 24);
    ("203.0.113.0", 24);
    ("240.0.0.0", 4);
    ("fc00::", 7);
    ("fe80::", 10);
    ("2001:db8::", 32);
    ("2001::", 32);
    ("2002::", 16);
    ("100::", 64);
    ("64:ff9b::", 96);
    ("64:ff9b:1::", 48);
    ("::ffff:0:0:0", 96);
  ]

let mem_network network bits ip =
  match Ipaddr.of_string network with
  | Error _ -> false
  | Ok network ->
      let a = Ipaddr.to_octets ip in
      let b = Ipaddr.to_octets network in
      String.length a = String.length b
      &&
      let whole = bits / 8 and rest = bits mod 8 in
      let rec check index =
        if index < whole then a.[index] = b.[index] && check (index + 1)
        else if rest = 0 then true
        else
          (* High bits of the partial octet: [lsl], not [lsr], so [fc00::/7] covers [fd12::1]. *)
          let mask = (0xff lsl (8 - rest)) land 0xff in
          Char.code a.[index] land mask = Char.code b.[index] land mask
      in
      check 0

let in_special_use ip = List.exists (fun (network, bits) -> mem_network network bits ip) special_use

let not_a_host ip =
  let octets = Ipaddr.to_octets ip in
  let all ch = String.for_all (fun byte -> byte = ch) octets in
  all '\x00' || (String.length octets = 4 && all '\xff')

let is_public_unicast ip =
  Ipaddr.is_global ip && (not (Ipaddr.is_multicast ip)) && not (in_special_use ip)

let satisfies_address rules ip =
  if List.exists (fun cidr -> mem_cidr cidr ip) rules.deny_cidrs then false
  else if List.exists (fun cidr -> mem_cidr cidr ip) rules.allow_cidrs then true
  else
    match rules.base with
    | Deny_all -> true
    | Public_web -> is_public_unicast ip
    | Private_web -> (not (Ipaddr.is_multicast ip)) && not (not_a_host ip)

let address_policy_note rules =
  match rules.base with
  | Deny_all -> "the grant's allowlist and CIDR rules govern which addresses may be dialled"
  | Public_web -> "the public-web policy allows only globally routable unicast addresses"
  | Private_web ->
      "the private-web policy reaches the operator's own network, but not a multicast group, a \
       broadcast address or the unspecified address"

let classify exn =
  match exn with
  (* Cancellation is Eio's control flow, not a failure: it propagates. *)
  | Eio.Cancel.Cancelled _ | Eio.Exn.Multiple _ -> raise exn
  | Eio.Io (Eio.Net.E (Eio.Net.Address_lookup_failed code), _) ->
      Error
        (Error.make Error.Unavailable
           ~message:
             ("the host could not be resolved (" ^ Eio.Net.Getaddrinfo_error.to_tag code ^ ")"))
  | Eio.Io (Eio.Net.E (Eio.Net.Connection_failure Eio.Net.Timeout), _) ->
      Error
        (Error.make Error.Timeout ~message:"connecting to the vetted address exceeded its bound")
  | Eio.Io (Eio.Net.E (Eio.Net.Connection_failure _), _) ->
      Error (Error.make Error.Unavailable ~message:"the endpoint refused the connection")
  | Eio.Io (Eio.Net.E (Eio.Net.Connection_reset _), _) ->
      Error (Error.make ~retryable:true Error.Failed ~message:"the endpoint reset the connection")
  | Eio.Io (Eio.Net.E Eio.Net.Invalid_option, _) ->
      Error (Error.make Error.Failed ~message:"the connection could not be set up")
  | Tls_eio.Tls_alert _ | Tls_eio.Tls_failure _ ->
      Error
        (Error.make ~retryable:false Error.Failed
           ~message:"the TLS handshake failed — the certificate was not trusted for that endpoint")
  | End_of_file ->
      Error
        (Error.make ~retryable:true Error.Failed
           ~message:"the endpoint closed the connection unexpectedly")
  (* cohttp-eio raises [Failure] with peer-controlled text on malformed responses; never echo it. *)
  | Failure _ | Invalid_argument _ ->
      Error
        (Error.make Error.Failed ~message:"the endpoint sent a response this client could not read")
  | Eio.Io _ -> Error (Error.make Error.Failed ~message:"the request failed")
  | _ -> raise exn

let policy_address rules (ip : Eio.Net.Ipaddr.v4v6) =
  match Ipaddr.of_octets (ip :> string) with
  | Ok address -> satisfies_address rules address
  | Error _ -> false

let resolve (t : 'tag confinement) destination =
  let* answers =
    try
      Ok
        (Eio.Net.getaddrinfo_stream ~service:(string_of_int destination.port) t.net destination.host)
    with ex -> classify ex
  in
  let on_port =
    List.filter_map
      (function `Tcp (ip, port) when port = destination.port -> Some ip | _ -> None)
      answers
  in
  if on_port = [] then
    Error
      (Error.make Error.Unavailable
         ~message:
           (Printf.sprintf "%s resolved to no address usable on port %d"
              (Error.sanitize destination.host) destination.port))
  else
    let vetted = List.filter (policy_address t.rules) on_port in
    match vetted with
    | [] ->
        Error
          (Error.make Error.Denied
             ~message:
               (Printf.sprintf
                  "%s resolved to %d address(es), none of which this grant may connect to (%s)"
                  (Error.sanitize destination.host) (List.length on_port)
                  (address_policy_note t.rules)))
    | address :: _ -> Ok address

let vet_public_host ~net ~host =
  match Ipaddr.of_string host with
  | Ok address ->
      if is_public_unicast address then Ok ()
      else
        Error
          (Error.make Error.Denied
             ~message:(Printf.sprintf "%s is not a public address" (Error.sanitize host)))
  | Error _ -> (
      let answers =
        try Ok (Eio.Net.getaddrinfo_stream ~service:"0" net host) with ex -> classify ex
      in
      let addresses =
        match answers with
        | Error _ -> []
        | Ok answers ->
            List.filter_map
              (function
                | `Tcp (ip, _) ->
                    let (ip : Eio.Net.Ipaddr.v4v6) = ip in
                    Option.map Ipaddr.to_string (Result.to_option (Ipaddr.of_octets (ip :> string)))
                | _ -> None)
              answers
      in
      if addresses = [] then
        Error
          (Error.make Error.Unavailable
             ~message:(Printf.sprintf "could not resolve %s" (Error.sanitize host)))
      else
        match
          List.sort String.compare
            (List.filter
               (fun address ->
                 match Ipaddr.of_string address with
                 | Ok value -> not (is_public_unicast value)
                 | Error _ -> true)
               addresses)
        with
        | [] -> Ok ()
        | first :: _ ->
            Error
              (Error.make Error.Denied
                 ~message:
                   (Printf.sprintf
                      "%s resolves to a non-public address (%s); fetching private, loopback and \
                       link-local addresses is disabled"
                      (Error.sanitize host) (Error.sanitize first))))

(* Reserved headers: authority owns host and framing; caller cannot override. *)
let authority_owned_headers =
  [ "host"; "content-length"; "transfer-encoding"; "connection"; "upgrade"; "keep-alive" ]

let is_token_character char =
  let code = Char.code char in
  code >= 0x21 && code <= 0x7e && code <> 0x3a

let header_value_is_valid value =
  String.for_all
    (fun char ->
      let code = Char.code char in
      (code >= 0x20 && code <= 0x7e) || code = 0x09 || code >= 0x80)
    value

let prepare_headers (request : request) =
  let headers = request.headers in
  let count = List.length headers in
  let bytes =
    List.fold_left
      (fun acc (name, value) -> acc + String.length name + String.length value)
      0 headers
  in
  if count > max_request_headers then
    Error
      (Error.make Error.Invalid
         ~message:(Printf.sprintf "a request carries at most %d headers" max_request_headers))
  else if bytes > max_request_header_bytes then
    Error
      (Error.make Error.Invalid
         ~message:
           (Printf.sprintf "the request headers are more than %d bytes in total"
              max_request_header_bytes))
  else
    let rec walk = function
      | [] -> Ok (Http.Header.of_list headers)
      | (name, value) :: rest ->
          if List.mem (String.lowercase_ascii name) authority_owned_headers then
            Error
              (Error.make Error.Invalid
                 ~message:
                   (Printf.sprintf
                      "%s is set by the authority, not by the caller: this grant fixes the Host \
                       header, the framing of the body, and one connection per request"
                      (Error.sanitize name)))
          else if not (String.for_all is_token_character name && header_value_is_valid value) then
            Error
              (Error.make Error.Invalid
                 ~message:
                   (Printf.sprintf
                      "the %s header is not a valid HTTP header: a name is token characters and a \
                       value carries no control characters"
                      (Error.sanitize name)))
          else walk rest
    in
    walk headers

let prepare_body ~max_request_bytes (request : request) =
  match request.body with
  | None -> Ok None
  | Some body when String.length body > max_request_bytes ->
      Error
        (Error.make Error.Invalid
           ~message:
             (Printf.sprintf "a request body is at most %d bytes through this grant"
                max_request_bytes))
  | Some body -> Ok (Some (Cohttp_eio.Body.of_string body))

let canonical_uri uri destination =
  let uri = Uri.with_scheme uri (Some (scheme_name destination.scheme)) in
  let uri = Uri.with_host uri (Some destination.host) in
  let uri = Uri.with_port uri (Some destination.port) in
  Uri.with_fragment uri None

type connection = [ Eio.Flow.two_way_ty | Eio.Resource.close_ty ] Eio.Resource.t

(* Connects directly to the vetted IP (never re-resolving) and wraps in TLS with SNI/cert check. *)
let open_connection (t : 'tag confinement) ~destination ~vetted sw : connection =
  let socket = Eio.Net.connect ~sw t.net (`Tcp (vetted, destination.port)) in
  match destination.scheme with
  | `Http -> (socket :> connection)
  | `Https -> (
      let config =
        match t.tls with
        | Some config -> config
        | None ->
            refuse
              (Error.make Error.Failed
                 ~message:"this grant was built without a usable TLS configuration")
      in
      match (destination.peer_name, destination.peer_ip) with
      | Some name, _ -> (Tls_eio.client_of_flow config ~host:name socket :> connection)
      | None, Some ip -> (Tls_eio.client_of_flow config ~ip socket :> connection)
      | None, None ->
          refuse
            (Error.make Error.Invalid
               ~message:
                 "an https endpoint needs a hostname or an address to verify the certificate \
                  against"))

let check_redirect (t : 'tag confinement) response =
  let status = Http.Status.to_int (Http.Response.status response) in
  if status < 300 || status >= 400 || status = 304 then Ok ()
  else
    match Http.Header.get (Http.Response.headers response) "location" with
    | None -> Ok ()
    | Some location -> (
        let target = Uri.of_string location in
        if Uri.scheme target = None then Ok ()
        else
          match decide_destination t target with
          | Ok _ -> Ok ()
          | Error _ ->
              Error
                (Error.make Error.Denied
                   ~message:
                     (Printf.sprintf
                        "the endpoint answered %d with a redirect to a host this grant does not \
                         allow (%s); nothing was followed"
                        status
                        (Error.sanitize (Uri.host_with_default ~default:"?" target)))))

module Capped_source = struct
  type t = { flow : Eio.Flow.source_ty Eio.Resource.t; limit : int; mutable read : int }

  let read_methods = []

  let single_read t buf =
    let remaining = t.limit - t.read + 1 in
    let slice = if Cstruct.length buf > remaining then Cstruct.sub buf 0 remaining else buf in
    let n = Eio.Flow.single_read t.flow slice in
    t.read <- t.read + n;
    if t.read > t.limit then raise Response_limit_exceeded;
    n
end

let ceiling_exceeded_error limit =
  Error.make Error.Denied
    ~message:
      (Printf.sprintf
         "the response is larger than the %d-byte ceiling (max_response_bytes may lower it, never \
          raise it); the body was not read"
         limit)

let send_raw (t : 'tag confinement) ~destination ?max_response_bytes request vetted consume =
  let limit =
    match max_response_bytes with
    | None -> t.max_response_bytes
    | Some requested -> min t.max_response_bytes requested
  in
  let* headers = prepare_headers request in
  let* body = prepare_body ~max_request_bytes:t.max_request_bytes request in
  let uri = canonical_uri request.uri destination in
  Eio.Switch.run (fun sw ->
      let client =
        Cohttp_eio.Client.make_generic (fun ~sw:_ (_uri : Uri.t) ->
            open_connection t ~destination ~vetted sw)
      in
      let response, body_flow =
        Cohttp_eio.Client.call client ~sw ~headers ?body (request.meth :> Http.Method.t) uri
      in
      let status = Http.Status.to_int (Http.Response.status response) in
      let* () = check_redirect t response in
      let resp_headers = Http.Header.to_list (Http.Response.headers response) in
      consume ~limit ~status ~headers:resp_headers body_flow)

let send (t : 'tag confinement) ~destination ?max_response_bytes request vetted =
  send_raw t ~destination ?max_response_bytes request vetted
    (fun ~limit ~status ~headers body_flow ->
      try
        let content = Eio.Buf_read.(take_all (of_flow body_flow ~max_size:(limit + 1))) in
        Ok ({ status; headers; body = content } : response)
      with Eio.Buf_read.Buffer_limit_exceeded -> Error (ceiling_exceeded_error limit))

let send_stream (t : 'tag confinement) ~destination ?max_response_bytes request vetted on_response =
  send_raw t ~destination ?max_response_bytes request vetted
    (fun ~limit ~status ~headers body_flow ->
      let state =
        { Capped_source.flow = (body_flow :> Eio.Flow.source_ty Eio.Resource.t); limit; read = 0 }
      in
      let capped : Eio.Flow.source_ty Eio.Resource.t =
        (Eio.Resource.T (state, Eio.Flow.Pi.source (module Capped_source))
          :> Eio.Flow.source_ty Eio.Resource.t)
      in
      try
        let value = on_response { status; headers } capped in
        Ok (value, status, state.read)
      with Response_limit_exceeded -> Error (ceiling_exceeded_error limit))

let request ~controls ?max_response_bytes (T t) request =
  Controls_raw.run controls ~operation:"net.request"
    ~measure:(fun (response : response) -> Some (String.length response.body))
    ~notes:(fun (response : response) -> [ ("status", string_of_int response.status) ])
    (fun () ->
      let* destination = decide_destination t request.uri in
      let* vetted = resolve t destination in
      try send t ~destination ?max_response_bytes request vetted with
      | Refusal error -> Error error
      | ex -> classify ex)

let request_stream ~controls ?max_response_bytes (T t) request ~on_response =
  let res =
    Controls_raw.run controls ~operation:"net.request_stream"
      ~measure:(fun (_value, _status, read_bytes) -> Some read_bytes)
      ~notes:(fun (_value, status, _read_bytes) -> [ ("status", string_of_int status) ])
      (fun () ->
        let* destination = decide_destination t request.uri in
        let* vetted = resolve t destination in
        try send_stream t ~destination ?max_response_bytes request vetted on_response with
        | Refusal error -> Error error
        | ex -> classify ex)
  in
  Result.map (fun (value, _status, _read_bytes) -> value) res

let header_ci name headers =
  let target = String.lowercase_ascii name in
  List.find_map (fun (k, v) -> if String.lowercase_ascii k = target then Some v else None) headers

let origin_of_uri uri =
  match (scheme_of_uri uri, Uri.host uri) with
  | Ok scheme, Some host -> (
      match (normalise_host host, port_of_uri uri scheme) with
      | Ok host, Ok port -> Some (scheme, host, port)
      | _ -> None)
  | _ -> None

let sensitive_redirect_headers = [ "authorization"; "proxy-authorization"; "cookie" ]

let strip_sensitive_headers headers =
  List.filter
    (fun (name, _) -> not (List.mem (String.lowercase_ascii name) sensitive_redirect_headers))
    headers

let is_redirect_status = function 301 | 302 | 303 | 307 | 308 -> true | _ -> false

let next_redirect_request (current : request) ~status ~location =
  let target = Uri.resolve "" current.uri (Uri.of_string location) in
  let same_origin =
    match (origin_of_uri current.uri, origin_of_uri target) with
    | Some a, Some b -> a = b
    | _ -> false
  in
  let headers = if same_origin then current.headers else strip_sensitive_headers current.headers in
  let meth, body =
    match (status, current.meth) with
    | 303, _ -> (`GET, None)
    | (301 | 302), `POST -> (`GET, None)
    | _ -> (current.meth, current.body)
  in
  { meth; uri = target; headers; body }

let request_following_redirects ~controls ?max_response_bytes ~max_redirects grant initial_request =
  if max_redirects < 0 then
    Error (Error.make Error.Invalid ~message:"max_redirects must be a non-negative integer")
  else
    let rec loop hops req =
      match request ~controls ?max_response_bytes grant req with
      | Error _ as err -> err
      | Ok (response : response) -> (
          if not (is_redirect_status response.status) then Ok response
          else
            match header_ci "location" response.headers with
            | None -> Ok response
            | Some location ->
                if hops >= max_redirects then
                  Error
                    (Error.make Error.Denied
                       ~message:
                         (Printf.sprintf "redirect chain exceeded max_redirects (%d)" max_redirects))
                else
                  let next_req = next_redirect_request req ~status:response.status ~location in
                  loop (hops + 1) next_req)
    in
    loop 0 initial_request

let ensure_rng () =
  try
    ignore (Mirage_crypto_rng.default_generator ());
    Ok ()
  with Mirage_crypto_rng.No_default_generator ->
    Error
      (Error.make Error.Failed
         ~message:
           "https needs a random generator: the application must install one (for example \
            Mirage_crypto_rng_unix.use_default ()) before a network grant is built")

let tls_config ?tls () =
  let* () = ensure_rng () in
  let* authenticator =
    match tls with
    | Some { authenticator = Some auth; _ } -> Ok auth
    | _ -> (
        match Ca_certs.authenticator () with
        | Ok auth -> Ok auth
        | Error (`Msg message) ->
            Error
              (Error.make Error.Unavailable
                 ~message:
                   ("the system trust anchors could not be read (" ^ Error.sanitize message
                  ^ "); ca-certs looks in the OS store, or at SSL_CERT_FILE when it is set")))
  in
  let certificates = match tls with Some { certificates; _ } -> certificates | None -> None in
  match Tls.Config.client ?certificates ~authenticator () with
  | Error (`Msg message) ->
      Error
        (Error.make Error.Failed
           ~message:("the TLS client configuration was rejected (" ^ Error.sanitize message ^ ")"))
  | Ok config -> Ok config

let authenticator_of_pem ~clock pem =
  match X509.Certificate.decode_pem_multiple pem with
  | Error (`Msg message) ->
      Error (Error.make Error.Invalid ~message:("CA certificate PEM: " ^ Error.sanitize message))
  | Ok [] -> Error (Error.make Error.Invalid ~message:"CA certificate PEM contains no certificates")
  | Ok certs ->
      let time () = Ptime.of_float_s (Eio.Time.now clock) in
      Ok (X509.Authenticator.chain_of_trust ~time certs)

let own_cert_of_pem ~cert_pem ~key_pem =
  match X509.Certificate.decode_pem_multiple cert_pem with
  | Error (`Msg message) ->
      Error
        (Error.make Error.Invalid ~message:("client certificate PEM: " ^ Error.sanitize message))
  | Ok [] ->
      Error (Error.make Error.Invalid ~message:"client certificate PEM contains no certificates")
  | Ok certs -> (
      match X509.Private_key.decode_pem key_pem with
      | Error (`Msg message) ->
          Error (Error.make Error.Invalid ~message:("client key PEM: " ^ Error.sanitize message))
      | Ok key -> Ok (`Single (certs, key)))

let request_ceiling max_request_bytes =
  if max_request_bytes <= 0 then
    Error (Error.make Error.Invalid ~message:"max_request_bytes must be a positive count of bytes")
  else if max_request_bytes > max_configurable_request_bytes then
    Error
      (Error.make Error.Invalid
         ~message:
           (Printf.sprintf "max_request_bytes is at most %d bytes" max_configurable_request_bytes))
  else Ok max_request_bytes

let response_ceiling max_response_bytes =
  if max_response_bytes <= 0 then
    Error (Error.make Error.Invalid ~message:"max_response_bytes must be a positive count of bytes")
  else if max_response_bytes > max_configurable_response_bytes then
    Error
      (Error.make Error.Invalid
         ~message:
           (Printf.sprintf "max_response_bytes is at most %d bytes" max_configurable_response_bytes))
  else Ok max_response_bytes

let compile_rules (r : rules) =
  let allow_http = List.mem `Http r.schemes in
  let allow_https = List.mem `Https r.schemes in
  if (not allow_http) && not allow_https then
    Error (Error.make Error.Invalid ~message:"rules.schemes must include at least `Http or `Https")
  else if r.base = Deny_all && r.allow_endpoints = [] && r.allow_hosts = [] then
    Error
      (Error.make Error.Invalid
         ~message:
           "a Deny_all policy needs at least one entry in allow_endpoints or allow_hosts; an empty \
            allowlist can reach nothing")
  else
    let* allow_endpoints = compile_endpoints r.allow_endpoints in
    let* allow_hosts = compile_host_patterns r.allow_hosts in
    let* deny_hosts = compile_host_patterns r.deny_hosts in
    Ok
      {
        base = r.base;
        port_policy = r.port_policy;
        allow_http;
        allow_https;
        allow_endpoints;
        allow_hosts;
        deny_hosts;
        allow_cidrs = r.allow_cidrs;
        deny_cidrs = r.deny_cidrs;
      }

let with_rules ~sw:_ ~net ?tls ?(max_request_bytes = default_max_request_bytes) ~max_response_bytes
    rules =
  let* max_request_bytes = request_ceiling max_request_bytes in
  let* max_response_bytes = response_ceiling max_response_bytes in
  let* compiled = compile_rules rules in
  let wants_https =
    compiled.allow_https
    && (compiled.base <> Deny_all
       || (not (String_set.is_empty compiled.allow_hosts.exact))
       || compiled.allow_hosts.suffixes <> []
       || Destination_set.exists (fun (s, _, _) -> s = `Https) compiled.allow_endpoints)
  in
  let* tls =
    if wants_https then
      let* config = tls_config ?tls () in
      Ok (Some config)
    else Ok None
  in
  Ok (T { net; max_request_bytes; max_response_bytes; rules = compiled; tls })

let with_endpoints ~sw ~net ?tls ?max_request_bytes ~max_response_bytes endpoints =
  if endpoints = [] then
    Error
      (Error.make Error.Invalid
         ~message:
           "with_endpoints needs at least one endpoint; an empty list is a grant that can reach \
            nothing, which is a configuration mistake rather than a policy")
  else
    let rules = { (default_rules Deny_all) with allow_endpoints = endpoints } in
    with_rules ~sw ~net ?tls ?max_request_bytes ~max_response_bytes rules

let with_public_web ~sw ~net ?tls ?(port_policy = Default_ports) ?max_request_bytes
    ~max_response_bytes () =
  let rules = { (default_rules Public_web) with port_policy } in
  with_rules ~sw ~net ?tls ?max_request_bytes ~max_response_bytes rules

let with_private_web ~sw ~net ?tls ?(port_policy = Default_ports) ?max_request_bytes
    ~max_response_bytes () =
  let rules = { (default_rules Private_web) with port_policy } in
  with_rules ~sw ~net ?tls ?max_request_bytes ~max_response_bytes rules
