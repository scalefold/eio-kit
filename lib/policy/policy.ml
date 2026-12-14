let with_root = Policy_fs.with_root
let with_written_root = Policy_fs.with_written_root

let default_max_read_bytes = Policy_fs.default_max_read_bytes
let default_max_write_bytes = Policy_fs.default_max_write_bytes
let default_max_entries = Policy_fs.default_max_entries

type endpoint = Policy_net.endpoint = {
  scheme : [ `Http | `Https ];
  host : string;
  port : int option;
}

let endpoint_of_uri = Policy_net.endpoint_of_uri
let default_max_request_bytes = Policy_net.default_max_request_bytes
let max_configurable_request_bytes = Policy_net.max_configurable_request_bytes
let default_max_response_bytes = Policy_net.default_max_response_bytes
let max_configurable_response_bytes = Policy_net.max_configurable_response_bytes

type port_policy = Policy_net.port_policy = Default_ports | Any_port

type cidr = Policy_net.cidr = V4 of Ipaddr.V4.Prefix.t | V6 of Ipaddr.V6.Prefix.t

let cidr_of_string = Policy_net.cidr_of_string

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

let default_rules = Policy_net.default_rules

type tls_options = Policy_net.tls_options = {
  authenticator : X509.Authenticator.t option;
  certificates : Tls.Config.own_cert option;
}

let authenticator_of_pem = Policy_net.authenticator_of_pem
let own_cert_of_pem = Policy_net.own_cert_of_pem

let with_rules = Policy_net.with_rules
let with_endpoints = Policy_net.with_endpoints
let with_public_web = Policy_net.with_public_web
let with_private_web = Policy_net.with_private_web
