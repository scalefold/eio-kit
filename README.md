# eio-kit

Shared OCaml 5 / Eio service libraries in one multi-package Dune workspace,
built around object-capability I/O confinement and MirageOS's pure-OCaml
protocol and crypto stack.

## Packages

| Package | Library | Status | Purpose |
|---|---|---|---|
| `eio-policy` | `eio_policy` | Active | Zero-MCP, zero-JSON I/O confinement (`Policy_net`, `Policy_fs`, `Authority`, `Policy`, `Error`, `Event`) |
| `eio-http-kit` | `eio_http_kit` | Planned (Rule of two) | Thin `cohttp-eio` router, auth, session cookies, `/healthz`, `/metrics`, handler test harness |
| `mcp-caps` | `mcp_caps` | Planned (Slice 2) | Thin compile-time capability-grant adapter over `eio-policy` + `mcp-kit` |

## Build & Test

Requires OCaml >= 5.3.0, Dune >= 3.11, and `libgmp-dev` (for `zarith` / `tls`).

```bash
opam install . --deps-only --with-test --with-doc -y
dune build @fmt
dune build @install
dune runtest --force
dune build @doc
```

## Documentation

- [doc/VISION.md](doc/VISION.md) — product intent, precedence order, and non-goals (steering authority)
- [doc/CAPABILITY.md](doc/CAPABILITY.md) — checkable promise rows anchored verbatim to the vision
- [doc/SLICES.md](doc/SLICES.md) — vertical delivery slices and done-observations
- [doc/ARCHITECTURE.md](doc/ARCHITECTURE.md) — ecosystem survey, module map, and pinning workflow
- [doc/CONSUMERS.md](doc/CONSUMERS.md) — consumer migration mappings (`seekwright`, `qa-bot`, `skill-server`) and planned package notes
