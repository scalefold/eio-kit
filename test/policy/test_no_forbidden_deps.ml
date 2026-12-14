let read_all path =
  let ic = open_in path in
  Fun.protect
    ~finally:(fun () -> close_in ic)
    (fun () ->
      let len = in_channel_length ic in
      really_input_string ic len)

let contains ~haystack ~needle =
  let n = String.length haystack and m = String.length needle in
  if m = 0 then true
  else
    let rec loop i =
      if i + m > n then false else if String.sub haystack i m = needle then true else loop (i + 1)
    in
    loop 0

let forbidden_in_dune = [ "mcp-kit"; "yojson"; "eio_main"; "mirage-crypto-rng.unix"; "unix" ]

let forbidden_in_ocaml = [ "Mcp_kit"; "Yojson"; "Unix."; "Eio_main" ]

let is_source_file name =
  name = "dune" || Filename.check_suffix name ".ml" || Filename.check_suffix name ".mli"

let check_policy_sources () =
  let dir = "../../lib/policy" in
  let entries =
    Sys.readdir dir |> Array.to_list |> List.filter is_source_file |> List.sort String.compare
  in
  Alcotest.(check bool) "found policy sources" true (List.length entries >= 10);
  List.iter
    (fun name ->
      let path = Filename.concat dir name in
      let content = read_all path in
      let tokens = if name = "dune" then forbidden_in_dune else forbidden_in_ocaml in
      List.iter
        (fun token ->
          if contains ~haystack:content ~needle:token then
            Alcotest.failf "%s must not reference forbidden dependency token %S" path token)
        tokens)
    entries

let () =
  Alcotest.run "eio-policy/deps"
    [
      ("boundary", [ Alcotest.test_case "zero forbidden dependencies" `Quick check_policy_sources ]);
    ]
