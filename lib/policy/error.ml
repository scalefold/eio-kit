type kind = Denied | Invalid | Unavailable | Timeout | Failed

type origin = Local | Transport

let max_message_bytes = 512

let is_control char =
  let code = Char.code char in
  code < 32 || code = 127

(* Backs up to UTF-8 lead byte so truncation never produces invalid UTF-8. *)
let utf8_start text limit =
  let length = String.length text in
  let off = min limit length in
  let is_continuation char = Char.code char land 0xC0 = 0x80 in
  if off >= length || not (is_continuation text.[off]) then off
  else
    let rec lead index =
      if index <= 0 then 0
      else if is_continuation text.[index - 1] then lead (index - 1)
      else index - 1
    in
    lead off

let sanitize message =
  let buffer = Buffer.create (String.length message) in
  String.iter
    (fun char ->
      if is_control char then Buffer.add_char buffer ' ' else Buffer.add_char buffer char)
    message;
  let text = String.trim (Buffer.contents buffer) in
  if String.length text <= max_message_bytes then text
  else String.sub text 0 (utf8_start text max_message_bytes) ^ "..."

let origin_of_kind = function
  | Denied | Invalid -> Local
  | Unavailable | Timeout | Failed -> Transport

let default_retryable = function
  | Denied | Invalid | Failed -> false
  | Unavailable | Timeout -> true

type t = { kind : kind; origin : origin; retryable : bool; message : string }

let make ?retryable kind ~message =
  let origin = origin_of_kind kind in
  (* Local policy/validation errors are never retryable regardless of caller override. *)
  let retryable =
    match origin with
    | Local -> false
    | Transport -> Option.value retryable ~default:(default_retryable kind)
  in
  { kind; origin; retryable; message = sanitize message }

let kind t = t.kind
let origin t = t.origin
let is_retryable t = t.retryable
let message t = t.message

let kind_to_string = function
  | Denied -> "denied"
  | Invalid -> "invalid"
  | Unavailable -> "unavailable"
  | Timeout -> "timeout"
  | Failed -> "failed"

let origin_to_string = function Local -> "local" | Transport -> "transport"

let render t = kind_to_string t.kind ^ ": " ^ t.message
