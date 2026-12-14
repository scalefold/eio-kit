type t = {
  log : (Event.t -> unit) option;
  operation_timeout : Eio.Time.Timeout.t;
  permits : Eio.Semaphore.t option;
}

let none = { log = None; operation_timeout = Eio.Time.Timeout.none; permits = None }

let with_log ~sink t = { t with log = Some sink }

let with_operation_timeout timeout t = { t with operation_timeout = timeout }

let with_max_concurrent limit t =
  if limit <= 0 then
    Error (Error.make Error.Invalid ~message:"max_concurrent must be a positive integer")
  else Ok { t with permits = Some (Eio.Semaphore.make limit) }

let emit t event = match t.log with None -> () | Some sink -> sink event

let outcome = function Ok _ -> Event.Ok | Error error -> Event.Failed (Error.kind error)

let with_permit t body =
  match t.permits with
  | None -> body ()
  | Some sem ->
      (* Acquire un-cancellably: [Eio.Semaphore.acquire] leaks a permit if cancelled while parked. *)
      Eio.Cancel.protect (fun () -> Eio.Semaphore.acquire sem);
      Fun.protect
        ~finally:(fun () -> Eio.Semaphore.release sem)
        (fun () ->
          Eio.Fiber.check ();
          body ())

let run t ~operation ?measure ?notes body =
  let result =
    with_permit t (fun () ->
        (* [run_exn] catches only [Eio.Time.Timeout]; [Cancelled] propagates. *)
        try Eio.Time.Timeout.run_exn t.operation_timeout body
        with Eio.Time.Timeout ->
          Error
            (Error.make Error.Timeout
               ~message:
                 (Printf.sprintf "%s: the operation exceeded its time bound and was cancelled"
                    operation)))
  in
  let event = Event.make ~operation (outcome result) in
  let event =
    match (result, measure) with
    | Ok value, Some measure -> (
        match measure value with None -> event | Some bytes -> Event.with_bytes bytes event)
    | _ -> event
  in
  let event =
    match (result, notes) with
    | Ok value, Some notes ->
        List.fold_left (fun acc (key, value) -> Event.add_note ~key ~value acc) event (notes value)
    | _ -> event
  in
  emit t event;
  result
