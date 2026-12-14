module Authority = Eio_policy.Authority
module Error = Eio_policy.Error
module Policy = Eio_policy.Policy

let kind_testable =
  Alcotest.testable (fun ppf kind -> Format.pp_print_string ppf (Error.kind_to_string kind)) ( = )

let root = Filename.temp_dir "eio-policy-fs" ""

let path name = Filename.concat root name

let write name contents =
  let channel = open_out (path name) in
  output_string channel contents;
  close_out channel

let () =
  Unix.mkdir (path "notes") 0o755;
  write "notes/answer.md" "the answer is 42\n";
  write "notes/plain.txt" "plain\n";
  write "small.txt" "0123456789\n";
  write "big.txt" (String.make (Policy.default_max_read_bytes + 1) 'x');
  Unix.symlink "/etc/passwd" (path "escape");
  Unix.symlink "/etc" (path "out-dir");
  Unix.symlink "notes/answer.md" (path "inner");
  Unix.symlink "notes" (path "inner-dir");
  Unix.symlink "nothing-here" (path "broken")

let with_ro_grant ?max_read_bytes ?max_entries f =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  match Policy.with_root ?max_read_bytes ?max_entries ~sw ~parent:(Eio.Stdenv.fs env) root with
  | Error error -> Alcotest.failf "with_root failed: %s" (Error.render error)
  | Ok confinement ->
      f (Authority.Fs.of_confinement ~mono_clock:(Eio.Stdenv.mono_clock env) confinement)

let with_rw_grant ?max_write_bytes name f =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dir = Filename.concat root name in
  match Policy.with_written_root ?max_write_bytes ~sw ~parent:(Eio.Stdenv.fs env) dir with
  | Error error -> Alcotest.failf "with_written_root failed: %s" (Error.render error)
  | Ok confinement ->
      f (Authority.Fs.of_confinement ~mono_clock:(Eio.Stdenv.mono_clock env) confinement)

let test_reads_and_escapes () =
  with_ro_grant @@ fun grant ->
  (match Authority.Fs.read_file grant "notes/answer.md" with
  | Ok content -> Alcotest.(check string) "regular read" "the answer is 42\n" content
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.read_file grant "inner" with
  | Ok content -> Alcotest.(check string) "in-root symlink" "the answer is 42\n" content
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.read_file grant "../../etc/passwd" with
  | Error error -> Alcotest.(check kind_testable) "dotdot refused" Error.Invalid (Error.kind error)
  | Ok _ -> Alcotest.fail "dotdot must fail");
  (match Authority.Fs.read_file grant "/etc/passwd" with
  | Error error ->
      Alcotest.(check kind_testable) "absolute refused" Error.Invalid (Error.kind error)
  | Ok _ -> Alcotest.fail "absolute path must fail");
  (match Authority.Fs.read_file grant "escape" with
  | Error error ->
      Alcotest.(check kind_testable) "escape symlink denied" Error.Denied (Error.kind error)
  | Ok _ -> Alcotest.fail "escape symlink must fail");
  (match Authority.Fs.read_file grant "out-dir/passwd" with
  | Error error ->
      Alcotest.(check kind_testable) "escape dir denied" Error.Denied (Error.kind error)
  | Ok _ -> Alcotest.fail "escape dir must fail");
  (match Authority.Fs.read_file grant "broken" with
  | Error error ->
      Alcotest.(check kind_testable)
        "broken symlink unavailable" Error.Unavailable (Error.kind error)
  | Ok _ -> Alcotest.fail "broken symlink must fail");
  match Authority.Fs.read_file grant "big.txt" with
  | Error error ->
      Alcotest.(check kind_testable) "over ceiling denied" Error.Denied (Error.kind error)
  | Ok _ -> Alcotest.fail "oversized file must fail"

let test_list_range_and_stat () =
  with_ro_grant ~max_entries:2 @@ fun grant ->
  (match Authority.Fs.list_dir grant "notes" with
  | Ok entries ->
      Alcotest.(check (list string)) "sorted listing" [ "answer.md"; "plain.txt" ] entries
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.list_dir ~max_entries:1 grant "notes" with
  | Error error ->
      Alcotest.(check kind_testable) "lowered entry cap" Error.Denied (Error.kind error)
  | Ok _ -> Alcotest.fail "entry cap must refuse");
  (match Authority.Fs.read_range ~max_bytes:4 grant ~offset:2 "small.txt" with
  | Ok (chunk, more) ->
      Alcotest.(check string) "slice" "2345" chunk;
      Alcotest.(check bool) "has more" true more
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.read_range grant ~offset:(-1) "small.txt" with
  | Error error ->
      Alcotest.(check kind_testable) "negative offset invalid" Error.Invalid (Error.kind error)
  | Ok _ -> Alcotest.fail "negative offset must fail");
  match Authority.Fs.stat grant "small.txt" with
  | Ok info -> Alcotest.(check int) "size_bytes" 11 info.size_bytes
  | Error error -> Alcotest.fail (Error.render error)

let test_writable_root_and_audit () =
  let events = ref [] in
  with_ro_grant (fun ro ->
      match Authority.Fs.atomic_write ro ~path:"nope.txt" ~contents:"x" with
      | Error error ->
          Alcotest.(check kind_testable) "read-only refuses write" Error.Denied (Error.kind error)
      | Ok () -> Alcotest.fail "read-only root must refuse writes");
  with_rw_grant ~max_write_bytes:16 "writable" @@ fun rw ->
  let rw = Authority.with_log ~sink:(fun ev -> events := ev :: !events) rw in
  (match Authority.Fs.atomic_write rw ~path:"hello.txt" ~contents:"hello world" with
  | Ok () -> ()
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.read_file rw "hello.txt" with
  | Ok content -> Alcotest.(check string) "written content" "hello world" content
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.atomic_write rw ~path:"too-big.txt" ~contents:"01234567890123456789" with
  | Error error -> Alcotest.(check kind_testable) "write cap denied" Error.Denied (Error.kind error)
  | Ok () -> Alcotest.fail "oversized write must fail");
  (match Authority.Fs.unlink rw "hello.txt" with
  | Ok () -> ()
  | Error error -> Alcotest.fail (Error.render error));
  (match Authority.Fs.unlink rw "hello.txt" with
  | Ok () -> ()
  | Error error -> Alcotest.fail (Error.render error));
  Alcotest.(check int) "5 audit events" 5 (List.length !events)

let () =
  Alcotest.run "eio-policy/fs"
    [
      ( "fs",
        [
          Alcotest.test_case "confined reads and escapes" `Quick test_reads_and_escapes;
          Alcotest.test_case "list_dir, read_range, stat" `Quick test_list_range_and_stat;
          Alcotest.test_case "writable root and audit events" `Quick test_writable_root_and_audit;
        ] );
    ]
