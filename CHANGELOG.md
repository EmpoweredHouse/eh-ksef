# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — unreleased

### Added

- Initial project scaffolding.
- `KSeF.Types`, `KSeF.Limits` and `KSeF.Error` — shared types, documented protocol
  limits, and a single normalized error type covering RFC 7807 Problem Details,
  the legacy `exception` envelope, in-body `status.code` failures, HTML
  interstitials, and transport errors.
- `KSeF.Config` — validated, explicit configuration with pluggable modules for
  every I/O edge.
- `KSeF.HTTP` behaviour with a `Req`-based default that opts into Problem Details
  errors and never retries non-idempotent requests.
- `KSeF.Telemetry` — `[:ksef, :request, :*]` spans and an optional default logger.
- `KSeF.Crypto` behaviour and `KSeF.Crypto.Default` — AES-256-CBC with PKCS#7
  padding, RSAES-OAEP key wrapping, KSeF token sealing, and SHA-256 file metadata,
  all on OTP's `:crypto` and `:public_key`.
- `KSeF.KeyStore` behaviour with `KSeF.KeyStore.API` (fetches and caches Ministry
  of Finance certificates, handles key rotation) and `KSeF.KeyStore.Static` (for
  tests and pinned deployments).
- `KSeF.Signer` behaviour and `KSeF.Signer.XmlDSig` — a pure-Elixir enveloped
  XAdES-BES signer supporting RSA (PKCS#1 v1.5 and PSS) and ECDSA on P-256, P-384
  and P-521, with no external binaries. Verified against `xmlsec1`.
- `KSeF.Signer.Canonicalizer` — Exclusive C14N, correcting `xmerl_c14n`'s handling
  of inherited default namespaces.
- `KSeF.X509.DN` — RFC 4514 distinguished-name formatting for `ds:X509IssuerName`.
- `KSeF.Auth` — the full challenge → submit → poll → redeem handshake, plus token
  refresh and session revocation.
- `KSeF.Credential` protocol with `KSeF.Credential.Certificate` (XAdES) and
  `KSeF.Credential.KsefToken` implementations, `KSeF.Context`, `KSeF.Session`.
- `KSeF.TokenStore` behaviour with an in-memory ETS default, and the optional
  `KSeF.Session.Server` for background token refresh.
- `KSeF.Certificates` — the full KSeF certificate lifecycle: limits, enrolment
  data, CSR generation, enrolment, status polling, retrieval and revocation.
- `KSeF.Certificates.CSR` and `KSeF.X509.DER` — PKCS#10 requests carrying
  attribute OIDs OTP's ASN.1 module cannot encode, verified against OpenSSL.
- `KSeF.Invoices` — metadata search, a lazy `stream_metadata/4` that handles
  paging, truncation and range chunking, single-invoice download, and encrypted
  asynchronous exports with hash verification and decryption.
- `KSeF.Invoices.Query` — validated search filters.
- `KSeF.Sessions` — interactive and batch sending sessions, invoice submission
  with client-side encryption, per-invoice and per-session status, and UPO
  retrieval.
- `KSeF.FormCode` — invoice schema codes, with an environment check that catches
  FA(2) outside TEST before a request is made.
- `KSeF.Invoice` and `KSeF.Invoice.Parser` — FA(2) and FA(3) XML parsed into typed
  structs, with `Decimal` amounts.
- `KSeF.Invoice.Builder` — FA(3) generation for the common VAT invoice.
- `KSeF.Invoice.Number` — KSeF number validation, including real-date and
  NIP-prefix checks.
- `KSeF.UPO` — parsing the official confirmation of receipt.
- `KSeF.Server` — an optional headless HTTP service exposing the library over
  JSON, with RFC 7807 errors, a self-served OpenAPI description, and a one-shot
  invoice submission endpoint. Behind optional `:plug` and `:bandit` dependencies.
- `mix ksef.server` for running the headless service in development, and
  `mix ksef.check_endpoints` for diffing implemented endpoints against the
  bundled OpenAPI description.
- Guides for authentication, certificates, fetching, sending, testing and the
  headless service.

### Fixed

- `KSeF.Invoices.stream_metadata/4` no longer repeats the same request when KSeF
  returns an empty page with `hasMore: true`; the offset never advanced, so the
  identical query ran until the internal 10 000-page guard.
- `KSeF.Invoices.query_metadata/4` validates `page_size` against KSeF's cap of
  100 instead of sending an over-large value to be rejected remotely.
- `KSeF.Invoice.Builder` merges VAT summary entries that share an FA field. 22%
  and 23% both report through `P_13_1`/`P_14_1`, and emitting one element per
  rate produced two `<P_13_1>` elements — not valid FA(3).
- `KSeF.Invoice.Parser` and `KSeF.UPO` take the first match for each field
  instead of concatenating every one. SweetXml's `s` modifier joins all matching
  text nodes, so a document repeating an element name — a correction block
  carrying its own `P_2` — produced values like `"FV/REALFV/OLD"`.
- `KSeF.Invoice.Parser` no longer mistakes ordinary Polish prose for a purchase
  order. `"po"` was matched as a substring, so a `DodatkowyOpis` key of
  `"Sposób płatności"` and footer text like `"Zapłata po terminie"` both yielded
  spurious references.
- `KSeF.Signer.XmlDSig` locates the root element via the parser rather than by
  scanning for the first tag-like string, which a comment such as
  `<!-- <Fake> -->` could satisfy.
- `KSeF.Invoices.Query` rejects a date range that runs backwards.
- `KSeF.Sessions.split_package/3` returns no parts for an empty archive instead
  of one zero-byte part.
- `KSeF.Auth.status/3` returns a validation error when the operation token is
  missing, rather than raising `KeyError`.

### Coverage

34 of the 59 endpoints in KSeF API v2. Authentication, certificates, fetching and
sending are complete; permissions, KSeF token management, Peppol and rate limits
are not yet wrapped.
