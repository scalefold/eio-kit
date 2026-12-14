(** Network confinement policy and bounded HTTP(S) execution. [t] is abstract, constructed via
    {!with_endpoints}, {!with_public_web}, {!with_private_web}, or {!with_rules}. Enforces
    DNS-to-connect pinning (anti-DNS rebinding), mandatory TLS hostname/IP verification (with
    optional per-grant custom CA and mTLS certificates), un-followed redirects by default (with
    opt-in {!request_following_redirects}), and streamed response byte caps. *)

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

val endpoint_of_uri : Uri.t -> (endpoint, Error.t) result
(** [endpoint_of_uri uri] turns an absolute HTTP(S) URI into an {!endpoint} using the same scheme,
    host, and port rules applied to requests. *)

type port_policy = Default_ports | Any_port

type cidr = V4 of Ipaddr.V4.Prefix.t | V6 of Ipaddr.V6.Prefix.t

val cidr_of_string : string -> (cidr, Error.t) result
(** [cidr_of_string s] parses an IPv4 or IPv6 CIDR prefix (for example ["10.0.0.0/8"] or
    ["fd00::/8"]). *)

type host_pattern =
  | Exact of string  (** matches only the normalized hostname *)
  | Suffix of string
      (** matches subdomains of the normalized suffix (["example.com"] or ["*.example.com"] matches
          ["api.example.com"], not the apex ["example.com"]) *)

type base_policy =
  | Deny_all  (** only hosts/endpoints matching [allow_endpoints] or [allow_hosts] are allowed *)
  | Public_web  (** globally routable unicast addresses outside the RFC 6890 special-use table *)
  | Private_web
      (** unicast addresses including private/loopback/link-local; rejects multicast and
          unspecified/broadcast *)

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

val default_rules : base_policy -> rules
(** [default_rules base] returns rules with [Default_ports], both [`Http] and [`Https] schemes, and
    empty allow/deny lists. *)

type tls_options = {
  authenticator : X509.Authenticator.t option;
  certificates : Tls.Config.own_cert option;
}
(** Per-grant TLS overrides. [authenticator = None] uses the system trust store via [Ca_certs];
    [certificates = Some _] presents client credentials for mTLS. Never mutates process-wide
    [SSL_CERT_FILE]. *)

val authenticator_of_pem :
  clock:_ Eio.Time.clock -> string -> (X509.Authenticator.t, Error.t) result
(** [authenticator_of_pem ~clock pem] decodes one or more PEM-encoded X.509 CA certificates into an
    [X509.Authenticator.t] using [clock] for validity checks. *)

val own_cert_of_pem : cert_pem:string -> key_pem:string -> (Tls.Config.own_cert, Error.t) result
(** [own_cert_of_pem ~cert_pem ~key_pem] decodes a PEM-encoded client certificate chain and private
    key for mTLS. *)

type t

val default_max_request_bytes : int

val max_configurable_request_bytes : int
(** Maximum [max_request_bytes] accepted by grant constructors. *)

val default_max_response_bytes : int

val max_configurable_response_bytes : int
(** Maximum [max_response_bytes] accepted by grant constructors. *)

val default_operation_timeout_seconds : float

val with_rules :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  rules ->
  (t, Error.t) result
(** [with_rules ~sw ~net ?tls ?max_request_bytes ~max_response_bytes rules] compiles and validates a
    composable egress policy. Precedence: [deny_hosts] and [deny_cidrs] always reject; [allow_cidrs]
    overrides [base] for non-denied addresses; under [Deny_all], hosts must match [allow_endpoints]
    or [allow_hosts] before any DNS lookup is attempted. *)

val with_endpoints :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  endpoint list ->
  (t, Error.t) result
(** [with_endpoints ~sw ~net ?tls ?max_request_bytes ~max_response_bytes endpoints] confines
    requests to an explicit allowlist of (scheme, host, port) endpoints. *)

val with_public_web :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?port_policy:port_policy ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  unit ->
  (t, Error.t) result
(** [with_public_web ~sw ~net ?tls ?port_policy ?max_request_bytes ~max_response_bytes ()] confines
    outbound requests to globally routable public addresses, rejecting private, loopback, multicast,
    and broadcast ranges. *)

val with_private_web :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?port_policy:port_policy ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  unit ->
  (t, Error.t) result
(** [with_private_web ~sw ~net ?tls ?port_policy ?max_request_bytes ~max_response_bytes ()] confines
    outbound requests allowing operator-approved intranet/private IP addresses while still rejecting
    multicast and broadcast ranges. *)

val vet_public_host : net:_ Eio.Net.t -> host:string -> (unit, Error.t) result
(** [vet_public_host ~net ~host] verifies via DNS that every resolved IP for [host] is globally
    routable and not private/loopback/multicast. Does not open sockets. *)

val request :
  controls:Controls_raw.t -> ?max_response_bytes:int -> t -> request -> (response, Error.t) result
(** Executes a single bounded HTTP(S) exchange. [max_response_bytes] may lower the grant ceiling,
    never raise it. Redirects (3xx) are returned, never followed; off-policy [Location] headers
    return [Denied]. *)

val request_stream :
  controls:Controls_raw.t ->
  ?max_response_bytes:int ->
  t ->
  request ->
  on_response:(response_head -> Eio.Flow.source_ty Eio.Resource.t -> 'a) ->
  ('a, Error.t) result
(** Streaming variant of {!val-request}. The source passed to [on_response] is byte-capped at the
    effective response ceiling and valid only until [on_response] returns; exceeding the cap returns
    [Denied]. *)

val request_following_redirects :
  controls:Controls_raw.t ->
  ?max_response_bytes:int ->
  max_redirects:int ->
  t ->
  request ->
  (response, Error.t) result
(** Opt-in redirect follower built on {!val-request}. Re-vets every [Location] hop against the grant
    policy, applies RFC 9110 method/body rewriting (303 -> GET; 301/302 POST -> GET; 307/308
    preserve), and strips [Authorization], [Proxy-Authorization], and [Cookie] on cross-origin hops.
*)
