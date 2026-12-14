# Vision

Every task, package, and design decision in `eio-kit` steers by this document;
if a task cannot be reconciled with it, the reconciliation is an explicit
decision logged in the amendment trail.

## Possibilities

`eio-kit` can become the shared OCaml 5 / Eio service foundation across all of
our Linux backend and MCP services: a compact workspace of independently
publishable opam packages that cover the two middle layers the ecosystem lacks
— confined, bounded I/O (`eio-policy`) and thin `cohttp-eio` operational server
plumbing (`eio-http-kit`) — plus the thin `mcp-caps` capability adapter over
`mcp-kit`. Each package remains small enough to audit in one sitting and
narrow enough to publish to `opam-repository` on its own.

## Main goals

1. Any OCaml 5 / Eio service can enforce DNS-to-connect pinning, RFC 6890 and
   composable CIDR/host egress rules, per-grant TLS/mTLS verification, opt-in
   redirect following, streamed response byte caps, `Eio.Path.open_subtree`
   filesystem confinement, and unified timeout/concurrency/audit bounds by
   depending on `eio-policy` alone, with zero MCP or JSON dependencies.
2. At least two production services (`seekwright` and `qa-bot`) run on
   `eio-policy` with zero duplicated HTTP-confinement or TLS-client boilerplate.
3. New OCaml HTTP/MCP services share one thin `cohttp-eio` operational kit
   (`eio-http-kit`) for routing, bearer auth, HttpOnly session cookies,
   `/healthz`, `prometheus-eio` `/metrics`, `mcp-kit-cohttp-eio` co-hosting,
   graceful shutdown, and in-process handler tests without adopting a
   monolithic web framework.

## Diagnosis

OCaml 5 + Eio already has mature pure-OCaml protocol, crypto, metrics, git,
schema, and MCP libraries on opam (`cohttp-eio`, `tls-eio`, `x509`, `ca-certs`,
`ipaddr`, `prometheus-eio`, `volgo-git-eio`, `jsonschema`, `mcp-kit`). What is
missing is not another HTTP parser or framework, but the safety and service
plumbing layer that every service otherwise hand-rolls inconsistently: SSRF-safe
pinned HTTP clients with per-grant CAs, confined filesystem roots, and thin
`cohttp-eio` server middleware and test harnesses.

## The bet

Standardize on OCaml 5 + Eio on Linux paired with MirageOS's pure-OCaml
protocol and crypto libraries, rather than Miou (`httpcats`/`vif`) or MirageOS
unikernels. Cost accepted: no code sharing with Miou-pinned web stacks, and
standard Linux/container operations instead of unikernel minimalism.

## Precedence

When two goods collide, the higher item wins:

1. **Confinement soundness over caller convenience** — never silently widen a
   grant, follow an unvetted redirect, trust `Content-Length`, or bypass TLS
   verification.
2. **Strict per-package dependency boundaries over single-package convenience**
   — `eio-policy` never imports `mcp-kit`, `yojson`, `unix`, or `eio_main`;
   each opam package carries only its own runtime dependencies.
3. **Rule of two over speculative abstraction** — no package or helper lands in
   `eio-kit` until at least two real services need it.
4. **Adopt opam packages over re-implementing** — compose `cohttp-eio`,
   `prometheus-eio`, `volgo-git-eio`, `jsonschema`, and `mcp-kit` directly
   instead of rewriting or hiding them.
5. **Caller-owned resilience over built-in policy magic** — expose structured
   local-vs-transport error classification so callers own retries, budgets, and
   circuit breakers.

## Non-goals

- **No full-stack web framework**: forbids adding an ORM, HTML template engine,
  dependency-injection container, or replacing `cohttp-eio` with a custom HTTP
  server stack.
- **No retries, circuit breakers, or connection pooling in `eio-policy`**:
  forbids automatic retry loops, backoff state, or persistent keep-alive pools
  inside policy grants.
- **No configuration parsing, CLI flags, or content parsing in `eio-policy`**:
  forbids TOML/JSON/env loaders, `cmdliner` flags, or HTML/JSON decoders inside
  `eio-policy`.
- **No Miou or MirageOS unikernel abstraction layer**: forbids scheduler-
  polymorphic functors bridging Eio and Miou or unikernel target shims.
- **No ambient process-global TLS or RNG mutation in libraries**: forbids
  calling `Mirage_crypto_rng_unix.use_default` or mutating `SSL_CERT_FILE`
  inside library code; the application binary owns RNG initialization.

## Amendment log

- **2026-12-14**: Initial vision drafted from the approved `eio-kit` stack plan
  (pending owner review of precedence wording).
