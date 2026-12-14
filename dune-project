(lang dune 3.11)

(name eio-policy)

(version 0.1.0)

(generate_opam_files true)

(license Apache-2.0)

(authors "Leonardo Schwarz <mail@leoschwarz.com>")

(maintainers "Leonardo Schwarz <mail@leoschwarz.com>")

(homepage "https://github.com/leoschwarz/eio-kit")

(bug_reports "https://github.com/leoschwarz/eio-kit/issues")

(package
 (name eio-policy)
 (synopsis "Object-capability I/O confinement and bounded execution for OCaml 5 / Eio")
 (description
  "Zero-MCP, zero-JSON confinement library for OCaml 5 and Eio: DNS-to-connect pinning, RFC 6890 and composable CIDR/host egress rules, per-grant TLS/mTLS verification, opt-in redirect following, streamed response byte caps, Eio.Path.open_subtree filesystem confinement, and unified timeout/concurrency/audit bounds.")
 (depends
  (ocaml
   (>= 5.3.0))
  (eio
   (>= 1.6))
  (uri
   (>= 4.0))
  (http
   (>= 6.0))
  (cohttp-eio
   (>= 6.0))
  (ipaddr
   (>= 5.5))
  (domain-name
   (>= 0.4))
  (tls
   (>= 2.0))
  (tls-eio
   (>= 2.0))
  (x509
   (>= 1.0))
  (ptime
   (>= 1.0))
  (ca-certs
   (>= 1.0))
  (mirage-crypto-rng
   (>= 1.5))
  (cstruct
   (>= 6.0))
  (optint
   (>= 0.3))
  (eio_main
   :with-test)
  (alcotest
   :with-test)))
