# Slices

Vertical slices derived from `doc/CAPABILITY.md`. Active slices carry concrete
done-observations; future slices stay one-line sketches and are re-derived at
each landing.

## Slice 1 — `eio-policy` extraction and Phase 1 upgrades (in progress)

**Rows:** `P-1`, `P-2`, `P-3`, `P-4`, `P-5`, `P-6`, `P-7`, `P-8`, `I-1`, `I-2`, `I-3`, `I-4`

**Done observation:**
- `eio-policy` builds as a standalone opam package with zero `mcp-kit`, `yojson`, `unix`, or `eio_main` library dependencies (`test/policy/test_no_forbidden_deps.ml` passes).
- Unit and loopback/scripted-network suites prove:
  - DNS-to-connect pinning and RFC 6890 / NAT64 / private-IP blocking (`P-1`).
  - Composable `with_rules` egress (HTTPS-only, exact/suffix host allow/deny, IPv4/IPv6 CIDR allow/deny with deny-wins) (`P-2`).
  - Per-grant custom `X509.Authenticator.t` and mTLS `Tls.Config.own_cert` wiring without `SSL_CERT_FILE` (`P-3`, `I-4`).
  - Default un-followed redirects plus opt-in `request_following_redirects` re-vetting every hop and stripping `Authorization`/`Cookie` cross-origin (`P-4`).
  - Buffered and streaming (`request_stream`) byte ceilings enforced on actual bytes read (`P-5`).
  - Confined `open_subtree` filesystem reads, range reads, dir listings, stats, atomic writes, and unlinks (`P-6`).
  - Per-operation timeout, cancellation-safe `Eio.Semaphore` concurrency ceiling, and content-free `Event.t` audit callbacks (`P-7`, `I-3`).
  - `Error.origin` (`Local` vs. `Transport`) and `Error.is_retryable` classification (`P-8`).
- `dune build @fmt`, `dune build @install`, `dune runtest --force`, and `dune build @doc` all pass.

## Slice 2 — Consumer 1 (`seekwright`) migration + `mcp-caps` (sketch)

**Rows:** `M-1`, `P-1`..`P-8`, `I-1`..`I-4`

Pin `eio-policy` in `seekwright`, thin `seekwright/lib/caps/` down to the `mcp-caps` adapter (or extract `mcp-caps` into `eio-kit`), and keep `seekwright`'s full unit + conformance gate green.

## Slice 3 — Consumer 2 (`qa-bot`) migration (sketch)

**Rows:** `P-2`, `P-3`, `P-5`, `P-8`

Replace `qa-bot`'s hand-rolled `orchestrator/lib/http_client.ml` with `eio-policy` grants using HTTPS-only composable rules, per-grant custom CA/mTLS, per-grant byte caps, and `Error.is_retryable` for caller-owned retry loops.

## Slice 4 — `eio-http-kit` (sketch — gated by Rule of two)

**Rows:** `H-1`, `H-2`

Add `lib/http_kit/` (~400–600 LOC over `cohttp-eio`) when a second OCaml HTTP/MCP service (such as a `skill-server` port) needs shared routing, bearer auth, signed HttpOnly session cookies, `/healthz`, `prometheus-eio` `/metrics`, `mcp-kit-cohttp-eio` co-hosting, graceful shutdown, and in-process Alcotest handler tests.
