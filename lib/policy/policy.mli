(** Confined grant policy constructors. Produces filesystem and network confinement decisions
    wrapped into unforgeable grants by {!Authority}. *)

val default_max_read_bytes : int
val default_max_write_bytes : int
val default_max_entries : int
val default_max_request_bytes : int
val max_configurable_request_bytes : int
val default_max_response_bytes : int
val max_configurable_response_bytes : int

val with_root :
  sw:Eio.Switch.t ->
  ?max_read_bytes:int ->
  ?max_entries:int ->
  parent:_ Eio.Path.t ->
  string ->
  (Policy_fs.t, Error.t) result
(** [with_root ~sw ~parent name] opens [parent / name] confined via [open_subtree]. Root is
    read-only; writes and unlinks return [Denied]. *)

val with_written_root :
  sw:Eio.Switch.t ->
  ?max_read_bytes:int ->
  ?max_write_bytes:int ->
  ?max_entries:int ->
  parent:_ Eio.Path.t ->
  string ->
  (Policy_fs.t, Error.t) result
(** [with_written_root ~sw ~parent name] creates [parent / name] if missing (mode 0o700) and opens a
    writable confined root supporting atomic writes and unlinks. *)

type endpoint = Policy_net.endpoint = {
  scheme : [ `Http | `Https ];
  host : string;
  port : int option;
}

val endpoint_of_uri : Uri.t -> (endpoint, Error.t) result

type port_policy = Policy_net.port_policy = Default_ports | Any_port

type cidr = Policy_net.cidr = V4 of Ipaddr.V4.Prefix.t | V6 of Ipaddr.V6.Prefix.t

val cidr_of_string : string -> (cidr, Error.t) result

type host_pattern = Policy_net.host_pattern = Exact of string | Suffix of string

type base_policy = Policy_net.base_policy = Deny_all | Public_web | Private_web

type rules = Policy_net.rules = {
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

type tls_options = Policy_net.tls_options = {
  authenticator : X509.Authenticator.t option;
  certificates : Tls.Config.own_cert option;
}

val authenticator_of_pem :
  clock:_ Eio.Time.clock -> string -> (X509.Authenticator.t, Error.t) result
(** See {!Policy_net.authenticator_of_pem}. *)

val own_cert_of_pem : cert_pem:string -> key_pem:string -> (Tls.Config.own_cert, Error.t) result
(** See {!Policy_net.own_cert_of_pem}. *)

val with_rules :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  rules ->
  (Policy_net.t, Error.t) result
(** See {!Policy_net.with_rules}. *)

val with_endpoints :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  endpoint list ->
  (Policy_net.t, Error.t) result
(** See {!Policy_net.with_endpoints}. *)

val with_public_web :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?port_policy:port_policy ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  unit ->
  (Policy_net.t, Error.t) result
(** See {!Policy_net.with_public_web}. *)

val with_private_web :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  ?tls:tls_options ->
  ?port_policy:port_policy ->
  ?max_request_bytes:int ->
  max_response_bytes:int ->
  unit ->
  (Policy_net.t, Error.t) result
(** See {!Policy_net.with_private_web}. *)
