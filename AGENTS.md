# AGENTS.md

Bootstrap for agents working in `eio-kit`. `doc/VISION.md` owns product intent,
precedence, and non-goals; if this file disagrees with `doc/VISION.md`,
`doc/VISION.md` wins.

## Standing context

Read before scoping or implementing work:
- `doc/VISION.md` — steering doc (precedence and non-goals).
- `doc/CAPABILITY.md` — checkable promise rows and parked items.
- `doc/SLICES.md` — active vertical slices.
- `doc/ARCHITECTURE.md` — module boundaries and adopted opam stack.

## Gate

Run all four before reporting done:

```bash
dune build @fmt
dune build @install
dune runtest --force
dune build @doc
```

## Non-negotiable invariants

- `eio-policy` never depends on `mcp-kit`, `yojson`, `unix`, or `eio_main`.
- `lib/policy/dune` keeps `policy_fs` and `controls_raw` in `private_modules`;
  grants in `Authority` stay abstract with no exposed constructors.
- Every `.ml` file has a companion `.mli` (except `controls_raw.ml`, which is
  intentionally unnameable outside `eio_policy`).
- Propagate `Eio.Cancel.Cancelled` and `Eio.Exn.Multiple` at every exception
  classification boundary; never swallow cancellation.
- Acquire `Eio.Semaphore` permits under `Eio.Cancel.protect` and call
  `Eio.Fiber.check ()` inside `Fun.protect ~finally:(fun () -> release sem)`.
- Comments state a constraint the compiler, types, and tests cannot enforce. No
  section banners in `.ml`, no restated signatures, no plan history.
- Never hand-edit generated `*.opam` files once `dune build @install` is active;
  edit `dune-project` and commit the regenerated diff.
- Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `ci:`).
