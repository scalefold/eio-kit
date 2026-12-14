# Consumers & Planned Package Notes

Concrete migration mappings for the services that motivate `eio-kit`, plus
design notes for planned packages (`eio-http-kit`, `mcp-caps`, parked
`eio-proc`). Scope and precedence remain governed by `doc/VISION.md` and
`doc/CAPABILITY.md`; this document records consumer requirements so nothing
from initial stack planning is lost.

## Consumer 1: `seekwright` (donor & first `eio-policy` consumer)

- **Role:** Original home of `lib/caps/` (`Policy_net`, `Policy_fs`,
  `Controls_raw`, `Policy`, `Authority`, `Error`, `Event`).
- **Migration (Slice 2):**
  - Pin `eio-policy` via `pin-depends` in `*.opam.template`.
  - Thin `lib/caps/` down to the `mcp-caps` adapter (`Tool`, `Registry`,
    `Server`) over `eio-policy` + `mcp-kit`, or depend on `mcp-caps` once
    extracted into `eio-kit`.
  - Preserve `seekwright`'s full unit, negative-compilation, and MCP
    conformance gates unchanged.
- **No unnecessary churn:** `seekwright` already serves `/metrics`, `/healthz`,
  and `/dashboard/metrics` cleanly; do not retrofit `prometheus-eio` or
  `eio-http-kit` into `seekwright` unless it grows new HTTP/metrics needs.

## Consumer 2: `qa-bot` (second `eio-policy` consumer)

- **Role:** Uses the same OCaml 5 / Eio stack (`eio`, `cohttp-eio`, `tls-eio`,
  `ca-certs`, `x509`, `mirage-crypto-rng`) and currently hand-rolls a bounded
  HTTPS client in `orchestrator/lib/http_client.ml`.
- **Duplicated logic replaced by `eio-policy` (Slice 3):**
  - Per-client custom CA & mTLS certificates (`int-ghminter` and LLM proxy)
    alongside system CAs for GitHub -> `Policy_net.tls_options` (`authenticator`
    + `certificates`) per grant, with no process-wide `SSL_CERT_FILE`.
  - HTTPS-only URL preflight validation -> `Policy_net.with_rules` with
    `schemes = [ `Https ]`.
  - Byte-capped response reading -> configurable per-grant `max_response_bytes`
    (replacing the hardcoded 8 MiB limit).
  - Per-request deadlines and short-lived switches -> `Authority.with_operation_timeout`
    + `Controls_raw.run`.
  - Local-vs-transport error classification (`retryable`) with
    `Eio.Cancel.Cancelled` propagation -> `Error.origin` (`Local | Transport`)
    and `Error.is_retryable`, letting `qa-bot` keep its domain retry loops and
    budget accounting outside `eio-policy`.
- **New guarantees gained:** Unforgeable per-grant endpoint pinning (instead of
  caller convention) and DNS-to-connect pinning / SSRF guards.

## Consumer 3: `skill-server` (future Go -> OCaml 5 / Eio port)

- **Status:** Stays in Go (~8,754 prod LOC, ~6,795 test LOC, 19 MCP tools,
  SEP-2640, Web UI, Prometheus `/metrics`, `git` CLI subprocesses, JSON Schema
  v6 + YAML validation) until `eio-policy` (Slices 1–3) and `eio-http-kit`
  (Slice 4) are proven.
- **Component mapping once ported:**
  - LLM & embedding HTTP calls (with caller-owned deferred retries) ->
    `eio-policy` (`with_rules`, `Error.is_retryable`).
  - HTTP routes (`/mcp`, `/ui`, `/ui/login`, `/ui/rpc`, `/ui/activity`,
    `/healthz`, `/metrics`) and e2e handler tests -> `eio-http-kit` +
    `prometheus-eio` (2.0).
  - `internal/gitrepo` (`git` CLI subprocesses) -> `volgo-git-eio`.
  - `internal/validate` (JSON Schema + YAML frontmatter) -> `jsonschema` /
    `jsonschema-validation` + `yaml`.
  - MCP server + SEP-2640 (`skills/list`, `skills/get`) -> `mcp-kit` (+ a small
    custom JSON-RPC method hook if `mcp-kit` does not expose one directly).

## Planned Package Design Notes

### `eio-http-kit` (~400–600 LOC, gated by Rule of two)

Thin operational server kit over `cohttp-eio` filling the Go `net/http` +
`httptest` ergonomics gap without becoming a web framework:

1. **Routing & middleware:** Composable `request -> response` handlers over
   `routes` or a minimal method/path matcher.
2. **Auth & sessions:**
   - Bearer-token authentication middleware (constant-time comparison, caller
     identity attached to request context / fiber-local storage).
   - Signed HttpOnly session cookies with TTL (no Eio session library exists on
     opam).
3. **Standard operational endpoints:**
   - `GET /healthz`.
   - One-line mount of `prometheus-eio`'s `GET /metrics`.
   - Clean co-hosting of `mcp-kit-cohttp-eio` (`/mcp`) alongside regular HTTP
     routes, including in-process delegation (e.g. `/ui/rpc` -> `/mcp`).
4. **Lifecycle:** Graceful shutdown on `SIGINT`/`SIGTERM` + `Eio.Net.listen
   ~reuse_addr:true`.
5. **In-process test harness:** Invoke handlers directly in `Alcotest` without
   binding TCP ports or fighting `cohttp-eio`'s private `conn`/`response` types.

### `mcp-caps` (Slice 2)

- Thin compile-time capability-grant adapter (`Tool`, `Registry.add ~grant`,
  `Server.of_registry`) bridging `eio-policy` and `mcp-kit`.
- Natural home for small `mcp-kit` extensions shared across services (such as a
  custom JSON-RPC method hook for SEP-2640 if `skill-server` is ported).

### `eio-proc` (Parked, ~150 LOC)

- Timeout-bounded `Eio.Process` runner with capped stdout/stderr capture, clean
  cancellation/termination, and typed exit/signal errors.
- Remains parked unless at least two services need non-git subprocesses beyond
  what `volgo-git-eio` already provides.
