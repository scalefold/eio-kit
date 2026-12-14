module Error = Eio_policy.Error
module Event = Eio_policy.Event

let renders_operation_and_outcome () =
  Alcotest.(check string)
    "ok" "policy.read_file ok"
    (Event.render (Event.make ~operation:"read_file" Event.Ok));
  Alcotest.(check string)
    "denied" "policy.request failed:denied bytes=12"
    (Event.render
       (Event.with_bytes 12 (Event.make ~operation:"request" (Event.Failed Error.Denied))))

let notes_are_bounded_and_content_free () =
  let event =
    List.fold_left
      (fun acc index ->
        Event.add_note ~key:"k" ~value:(Printf.sprintf "value %d\nsecond line" index) acc)
      (Event.make ~operation:"read_file" Event.Ok)
      (List.init (Event.max_notes + 4) Fun.id)
  in
  Alcotest.(check int) "notes capped" Event.max_notes (List.length (Event.notes event));
  Alcotest.(check bool) "no second line" false (String.contains (Event.render event) '\n')

let operation_and_keys_cannot_break_the_line () =
  let event =
    Event.add_note ~key:"key\nwith newline" ~value:"value"
      (Event.make ~operation:"read_\nfile" Event.Ok)
  in
  Alcotest.(check string) "operation sanitized" "read_ file" (Event.operation event);
  Alcotest.(check bool) "no second line" false (String.contains (Event.render event) '\n')

let () =
  Alcotest.run "eio-policy/event"
    [
      ( "event",
        [
          Alcotest.test_case "rendered one line" `Quick renders_operation_and_outcome;
          Alcotest.test_case "notes stay bounded" `Quick notes_are_bounded_and_content_free;
          Alcotest.test_case "operation and keys stay one line" `Quick
            operation_and_keys_cannot_break_the_line;
        ] );
    ]
