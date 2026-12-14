# Capabilities

Checkable promise rows flattened from `doc/VISION.md`. Every row quotes its
vision anchor verbatim or is marked as an invariant (`I-*`).

## `eio-policy` (`P-*`)

| ID | Promise | Verbatim Vision Anchor |
|---|---|---|
| `P-1` | Outbound HTTP(S) resolves DNS once, vets every resolved IP against the grant's address policy, and dials the vetted IP directly without re-resolving. | "enforce DNS-to-connect pinning, RFC 6890 and composable CIDR/host egress rules" |
| `P-2` | Composable egress rules support `Deny_all` / `Public_web` / `Private_web` base policies, scheme restrictions (including HTTPS-only), port policies, exact/suffix host allow/deny lists, and IPv4/IPv6 CIDR allow/deny lists with deny-wins precedence. | "RFC 6890 and composable CIDR/host egress rules" |
| `P-3` | Each network grant accepts optional per-grant `X509.Authenticator.t` (custom CA) and `Tls.Config.own_cert` (mTLS client cert) overrides without mutating `SSL_CERT_FILE`, verifying SNI/hostname or IP on every TLS handshake. | "per-grant TLS/mTLS verification" |
| `P-4` | `Authority.Net.request` never follows redirects and refuses off-policy `Location` targets; opt-in `request_following_redirects ~max_redirects` re-vets every hop and strips `Authorization`, `Proxy-Authorization`, and `Cookie` on cross-origin hops. | "opt-in redirect following" |
| `P-5` | Both buffered (`request`) and streaming (`request_stream`) HTTP operations enforce byte caps on actual bytes read (ignoring `Content-Length`), returning `Denied` when exceeded. | "streamed response byte caps" |
| `P-6` | Filesystem grants confine all reads, range reads, directory listings, stats, atomic writes, and unlinks beneath an `Eio.Path.open_subtree` root with bounded byte and entry ceilings. | "`Eio.Path.open_subtree` filesystem confinement" |
| `P-7` | Every grant operation runs under unified timeout (`Eio.Time.Timeout`), optional per-grant concurrency ceiling (`Eio.Semaphore` with cancellation-safe permit handling), and content-free `Event.t` audit callbacks. | "unified timeout/concurrency/audit bounds" |
| `P-8` | `Error.t` sanitizes messages to one bounded UTF-8 line (<= 512 bytes) and classifies failures into `Local` vs. `Transport` origin plus `is_retryable` so callers own retries and budgets. | "expose structured local-vs-transport error classification so callers own retries, budgets, and circuit breakers" |

## `eio-http-kit` (`H-*`)

| ID | Promise | Verbatim Vision Anchor |
|---|---|---|
| `H-1` | Thin `cohttp-eio` router and middleware supporting composable handlers, bearer auth (constant-time compare), and signed HttpOnly session cookies with TTL. | "share one thin `cohttp-eio` operational kit (`eio-http-kit`) for routing, bearer auth, HttpOnly session cookies" |
| `H-2` | Built-in operational mounts for `GET /healthz`, `prometheus-eio` `GET /metrics`, `mcp-kit-cohttp-eio` `/mcp` co-hosting, graceful shutdown, and an in-process Alcotest handler harness. | "`/healthz`, `prometheus-eio` `/metrics`, `mcp-kit-cohttp-eio` co-hosting, graceful shutdown, and in-process handler tests" |

## `mcp-caps` (`M-*`)

| ID | Promise | Verbatim Vision Anchor |
|---|---|---|
| `M-1` | Compile-time capability-gated `Tool`, `Registry.add ~grant`, and `Server.of_registry` adapter bridging `eio-policy` grants to `mcp-kit`. | "the thin `mcp-caps` capability adapter over `mcp-kit`" |

## Invariants (`I-*`)

| ID | Invariant | Justification |
|---|---|---|
| `I-1` | `eio-policy` has zero dependency on `mcp-kit`, `yojson`, `unix`, or `eio_main` (enforced by Dune and a source-level guard test). | "Strict per-package dependency boundaries over single-package convenience" |
| `I-2` | `policy_fs` and `controls_raw` stay in `private_modules`; `Authority.t` exposes no constructors so grants cannot be forged or widened. | "Confinement soundness over caller convenience" |
| `I-3` | `Eio.Cancel.Cancelled` and `Eio.Exn.Multiple` always propagate out of `Policy_net`, `Policy_fs`, and `Controls_raw`. | Eio cancellation safety (no swallowed cancellation or leaked semaphore permits). |
| `I-4` | Library code never calls `Mirage_crypto_rng_unix.use_default`; TLS grant construction checks `Mirage_crypto_rng.default_generator ()` and returns `Error` if absent. | "No ambient process-global TLS or RNG mutation in libraries" |

## Parked

- **`eio-proc` (timeout-bounded `Eio.Process` runner)**: parked under Rule of two ("no package or helper lands in `eio-kit` until at least two real services need it"). `volgo-git-eio` covers git subprocesses; revisit `eio-proc` only if two services need non-git bounded subprocesses.
