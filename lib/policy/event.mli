(** Content-free audit events for authority operations. Records operation name, outcome, byte
    counts, and bounded notes without logging sensitive request or response bodies. *)

type outcome = Ok | Failed of Error.kind

type t

val make : operation:string -> outcome -> t
(** [operation] is a constant name from the authority API, never a path or URL; it goes through
    {!Error.sanitize} so the rendered line stays one line. *)

val with_bytes : int -> t -> t

val add_note : key:string -> value:string -> t -> t
(** Both [key] and [value] go through {!Error.sanitize}, and the list is capped at [max_notes]. *)

val operation : t -> string

val outcome : t -> outcome

val outcome_to_string : outcome -> string
(** ["ok"], or ["failed:"] followed by {!Error.kind_to_string}. *)

val bytes : t -> int option

val notes : t -> (string * string) list

val render : t -> string

val max_notes : int
