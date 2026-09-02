# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — unreleased

### Added

- Initial project scaffolding.
- `EhKsef.Limits.check_date_range/2`, called by `EhKsef.Invoices.query_metadata/4`
  and `EhKsef.Invoices.export/4`: a `dateRange` wider than
  `EhKsef.Limits.max_date_range_days/0` now fails locally with a `:validation` error
  naming `date_from` and `date_to`, instead of an HTTP 400 code 21405 that names no
  field.
- `EhKsef.Types`, `EhKsef.Limits` and `EhKsef.Error` — shared types, documented protocol
  limits, and a single normalized error type covering RFC 7807 Problem Details,
  the legacy `exception` envelope, in-body `status.code` failures, HTML
  interstitials, and transport errors.
- `EhKsef.Config` — validated, explicit configuration with pluggable modules for
  every I/O edge.
- `EhKsef.HTTP` behaviour with a `Req`-based default that opts into Problem Details
  errors and never retries non-idempotent requests.
- `EhKsef.Telemetry` — `[:eh_ksef, :request, :*]` spans and an optional default logger.
- `EhKsef.Crypto` behaviour and `EhKsef.Crypto.Default` — AES-256-CBC with PKCS#7
  padding, RSAES-OAEP key wrapping, KSeF token sealing, and SHA-256 file metadata,
  all on OTP's `:crypto` and `:public_key`.
- `EhKsef.KeyStore` behaviour with `EhKsef.KeyStore.API` (fetches and caches Ministry
  of Finance certificates, handles key rotation) and `EhKsef.KeyStore.Static` (for
  tests and pinned deployments).
- `EhKsef.Signer` behaviour and `EhKsef.Signer.XmlDSig` — a pure-Elixir enveloped
  XAdES-BES signer supporting RSA (PKCS#1 v1.5 and PSS) and ECDSA on P-256, P-384
  and P-521, with no external binaries. Verified against `xmlsec1`.
- `EhKsef.Signer.Canonicalizer` — Exclusive C14N, correcting `xmerl_c14n`'s handling
  of inherited default namespaces.
- `EhKsef.X509.DN` — RFC 4514 distinguished-name formatting for `ds:X509IssuerName`.
- `EhKsef.Auth` — the full challenge → submit → poll → redeem handshake, plus token
  refresh and session revocation.
- `EhKsef.Credential` protocol with `EhKsef.Credential.Certificate` (XAdES) and
  `EhKsef.Credential.KsefToken` implementations, `EhKsef.Context`, `EhKsef.Session`.
- `EhKsef.TokenStore` behaviour with an in-memory ETS default, and the optional
  `EhKsef.Session.Server` for background token refresh, whose `fetch/2` returns the
  config alongside the session so the two cannot be mismatched.
- `EhKsef.Certificates` — the full KSeF certificate lifecycle: limits, enrolment
  data, CSR generation, enrolment, status polling, retrieval and revocation.
- `EhKsef.Certificates.CSR` — PKCS#10 requests carrying attribute OIDs OTP's ASN.1
  module cannot encode, built on an internal DER encoder and verified against OpenSSL.
- `EhKsef.Invoices` — metadata search, a lazy `stream_metadata/4` that handles
  paging, truncation and range chunking, single-invoice download with
  `get_and_parse/4`, and encrypted asynchronous exports with hash verification and
  decryption. An export carries the AES key it was created with, since KSeF does not
  store it and the package is unreadable without it.
- `EhKsef.Invoices.Query` — validated search filters, accepting `:seller`/`:buyer`
  for KSeF's `:subject1`/`:subject2` and a plain `Date` for either end of a range.
- `EhKsef.Sending` — interactive and batch sending sessions, invoice submission
  with client-side encryption, per-invoice and per-session status, and UPO
  retrieval. `send_all/4` runs the whole interactive flow in one call.
  `EhKsef.Sending.Session`, `Package`, `Part` and `UploadRequest` type the flow, and
  the batch encryption key travels on the package so it cannot be mismatched with the
  one the session declares.
- `EhKsef.FormCode` — invoice schema codes, with an environment check that catches
  FA(2) outside TEST before a request is made.
- `EhKsef.Invoice` and `EhKsef.Invoice.Parser` — FA(2) and FA(3) XML parsed into typed
  structs, with `Decimal` amounts.
- `EhKsef.Invoice.Builder` — FA(3) generation for the common VAT invoice, and
  `validate/2`, which checks any document against an FA XSD locally and reports
  every complaint as `"<path>: <problem>"` in the same `:details` shape KSeF's own
  multi-error responses use. The schema is supplied by the caller, not bundled.
- `EhKsef.Invoice.Number` — KSeF number validation, including real-date and
  NIP-prefix checks.
- `EhKsef.UPO` — parsing the official confirmation of receipt.
- `EhKsef.Server` — an optional headless HTTP service exposing the library over
  JSON, with RFC 7807 errors, a self-served OpenAPI description, and a one-shot
  invoice submission endpoint. Behind optional `:plug` and `:bandit` dependencies.
  Its own field names are snake_case in both directions, matching the Elixir API
  rather than KSeF's camelCase; enum *values* are accepted in either spelling.
- `mix eh_ksef.server` for running the headless service in development, and
  `mix eh_ksef.check_endpoints` for diffing implemented endpoints against the
  bundled OpenAPI description.
- Guides for authentication, certificates, fetching, sending, testing and the
  headless service.

### Fixed

- `EhKsef.Invoices.stream_metadata/4` no longer repeats the same request when KSeF
  returns an empty page with `hasMore: true`; the offset never advanced, so the
  identical query ran until the internal 10 000-page guard.
- `EhKsef.Invoices.query_metadata/4` validates `page_size` against KSeF's documented
  range instead of sending an out-of-range value to be rejected remotely.
- `mix precommit` reaches its last step. The alias ends in `mix test`, which refuses
  to run outside `MIX_ENV=test`, and `precommit` was missing from `preferred_envs` —
  so the documented pre-push gate always failed on the test run. CI never caught it
  because it sets `MIX_ENV=test` globally and runs the steps separately.
- `EhKsef.Invoice.Builder` merges VAT summary entries that share an FA field. 22%
  and 23% both report through `P_13_1`/`P_14_1`, and emitting one element per
  rate produced two `<P_13_1>` elements — not valid FA(3).
- `EhKsef.Invoice.Parser` and `EhKsef.UPO` take the first match for each field
  instead of concatenating every one. SweetXml's `s` modifier joins all matching
  text nodes, so a document repeating an element name — a correction block
  carrying its own `P_2` — produced values like `"FV/REALFV/OLD"`.
- `EhKsef.Invoice.Parser` no longer mistakes ordinary Polish prose for a purchase
  order. `"po"` was matched as a substring, so a `DodatkowyOpis` key of
  `"Sposób płatności"` and footer text like `"Zapłata po terminie"` both yielded
  spurious references.
- `EhKsef.Signer.XmlDSig` locates the root element via the parser rather than by
  scanning for the first tag-like string, which a comment such as
  `<!-- <Fake> -->` could satisfy.
- `EhKsef.Invoices.Query` rejects a date range that runs backwards.
- `EhKsef.Sending.split_package/3` returns no parts for an empty archive instead
  of one zero-byte part.
- `EhKsef.Auth.status/3` returns a validation error when the operation token is
  missing, rather than raising `KeyError`.

### Coverage

34 of the 59 endpoints in KSeF API v2. Authentication, certificates, fetching and
sending are complete; permissions, KSeF token management, Peppol and rate limits
are not yet wrapped.
