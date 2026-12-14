module Error = Eio_policy.Error

let check_message what input expected =
  Alcotest.(check string) what expected (Error.sanitize input)

let one_line () =
  check_message "newlines collapse" "first\nsecond\rthird\tfourth" "first second third fourth";
  check_message "edges trim" "   padded\n" "padded";
  let error = Error.make Error.Failed ~message:"provider said:\nSECRET" in
  Alcotest.(check string) "one line" "provider said: SECRET" (Error.message error)

let is_valid_utf8 text =
  let length = String.length text in
  let rec continuation index stop accumulated =
    if index > stop then Some accumulated
    else
      let byte = Char.code text.[index] in
      if byte land 0xC0 <> 0x80 then None
      else continuation (index + 1) stop ((accumulated lsl 6) lor (byte land 0x3F))
  in
  let rec go index =
    if index >= length then true
    else
      let byte = Char.code text.[index] in
      if byte < 0x80 then go (index + 1)
      else
        let needed, minimum =
          if byte land 0xE0 = 0xC0 then (1, 0x80)
          else if byte land 0xF0 = 0xE0 then (2, 0x800)
          else if byte land 0xF8 = 0xF0 then (3, 0x10000)
          else (-1, 0)
        in
        if needed < 0 || index + needed >= length then false
        else
          match continuation (index + 1) (index + needed) (byte land (0x7F lsr (needed + 1))) with
          | None -> false
          | Some codepoint ->
              codepoint >= minimum && codepoint <= 0x10FFFF
              && (not (codepoint >= 0xD800 && codepoint <= 0xDFFF))
              && go (index + needed + 1)
  in
  go 0

let truncated_prefix sanitized =
  if String.ends_with ~suffix:"..." sanitized then
    String.sub sanitized 0 (String.length sanitized - 3)
  else sanitized

let bounded () =
  let long = String.make (Error.max_message_bytes + 900) 'a' in
  let sanitized = Error.sanitize long in
  Alcotest.(check bool)
    "cut, not kept" true
    (String.length sanitized > Error.max_message_bytes
    && String.length sanitized <= Error.max_message_bytes + 3
    && is_valid_utf8 (truncated_prefix sanitized))

let utf8_cut_is_never_mid_sequence () =
  let is_lead char = Char.code char land 0xC0 = 0xC0 in
  let repeat text count = String.concat "" (List.init count (fun _ -> text)) in
  List.iter
    (fun text ->
      let sanitized = Error.sanitize text in
      let prefix = truncated_prefix sanitized in
      Alcotest.(check bool) "cut happened" true (String.length prefix < String.length text);
      Alcotest.(check bool) "valid UTF-8" true (is_valid_utf8 prefix);
      Alcotest.(check bool)
        "not a lead byte" false
        (is_lead prefix.[String.length prefix - 1]);
      Alcotest.(check bool)
        "within cap" true
        (String.length sanitized <= Error.max_message_bytes + 3))
    [ repeat "é" 300; repeat "あ" 300; repeat "abé" 600 ]

let idempotent () =
  List.iter
    (fun text ->
      let once = Error.sanitize text in
      Alcotest.(check string) "sanitize twice" once (Error.sanitize once))
    [ "a\nb"; String.make (Error.max_message_bytes * 2) 'x'; ""; "  ok  " ]

let classification_is_stable () =
  let cases =
    [
      (Error.Denied, "denied", Error.Local, "local", false);
      (Error.Invalid, "invalid", Error.Local, "local", false);
      (Error.Unavailable, "unavailable", Error.Transport, "transport", true);
      (Error.Timeout, "timeout", Error.Transport, "transport", true);
      (Error.Failed, "failed", Error.Transport, "transport", false);
    ]
  in
  List.iter
    (fun (kind, name, expected_origin, origin_name, expected_retryable) ->
      let error = Error.make kind ~message:"x" in
      Alcotest.(check string) name name (Error.kind_to_string (Error.kind error));
      Alcotest.(check string) "render" (name ^ ": x") (Error.render error);
      Alcotest.(check string)
        "origin" origin_name
        (Error.origin_to_string (Error.origin error));
      Alcotest.(check bool) "origin value" true (Error.origin error = expected_origin);
      Alcotest.(check bool) "retryable" expected_retryable (Error.is_retryable error))
    cases;
  let local_override = Error.make ~retryable:true Error.Denied ~message:"blocked" in
  Alcotest.(check bool) "local is never retryable" false (Error.is_retryable local_override);
  let transport_override = Error.make ~retryable:true Error.Failed ~message:"reset" in
  Alcotest.(check bool) "transport override works" true (Error.is_retryable transport_override)

let () =
  Alcotest.run "eio-policy/error"
    [
      ( "error",
        [
          Alcotest.test_case "a message is one line" `Quick one_line;
          Alcotest.test_case "a message is bounded" `Quick bounded;
          Alcotest.test_case "a cut cannot split a character" `Quick utf8_cut_is_never_mid_sequence;
          Alcotest.test_case "sanitize is idempotent" `Quick idempotent;
          Alcotest.test_case "classification is stable" `Quick classification_is_stable;
        ] );
    ]
