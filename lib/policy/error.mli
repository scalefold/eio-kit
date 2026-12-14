(** Sanitized, bounded failure values for policy-confined operations. Messages are collapsed into a
    single UTF-8 line (at most [max_message_bytes]) stripped of control characters, raw exceptions,
    and headers, and classified by {!val-kind}, {!val-origin}, and {!is_retryable}. *)

type kind =
  | Denied  (** the operation is outside what the grant allows *)
  | Invalid  (** the input was rejected before any I/O was attempted *)
  | Unavailable  (** the endpoint could not be reached, or the resource is absent *)
  | Timeout  (** the operation exceeded its time bound *)
  | Failed  (** the operation reached the target and failed *)

type origin =
  | Local  (** policy denial, invalid input, or ceiling enforcement — never a transport fault *)
  | Transport  (** DNS, connect, TLS, timeout, or upstream I/O fault *)

type t

val make : ?retryable:bool -> kind -> message:string -> t
(** [make ?retryable kind ~message] sanitizes [message] on entry. [origin] is derived from [kind]
    ([Denied] and [Invalid] are [Local]; [Unavailable], [Timeout], and [Failed] are [Transport]).
    [retryable] defaults to [true] for [Unavailable] and [Timeout], and [false] otherwise. *)

val kind : t -> kind

val origin : t -> origin

val is_retryable : t -> bool
(** [true] when the fault is a transient transport failure (for example timeout, DNS/connect
    unavailability, or connection reset); always [false] for [Local] errors. *)

val message : t -> string
(** Already-sanitized message; never the raw input. *)

val kind_to_string : kind -> string

val origin_to_string : origin -> string

val render : t -> string
(** One line, [kind]-prefixed, suitable for logs or caller-facing errors. *)

val sanitize : string -> string
(** Collapse control characters (including newlines) to spaces, trim, and cut at [max_message_bytes]
    on a UTF-8 boundary. *)

val max_message_bytes : int
