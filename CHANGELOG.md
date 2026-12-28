# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Breaking:** a document with a document type declaration (`<!DOCTYPE …>`) is refused, whatever
  the declaration says. `EhKsef.Invoice.Parser.parse/2`, `EhKsef.UPO.parse/1` and
  `EhKsef.Invoice.Builder.validate/2` return an error of kind `:validation`, and
  `EhKsef.Signer.XmlDSig.sign/2` and `verify/2` one of kind `:signing`;
  `EhKsef.Invoice.Parser.schema/1` returns `nil`. No document of KSeF's carries one. To sign a
  document of your own that does, remove the declaration first.
- **Breaking:** the same functions refuse a document with content after its root element, which is
  not well-formed XML. White space, comments and processing instructions there are still accepted.
- `EhKsef.Invoice.Builder.validate/2` checks a document against the caller's schema alone, and
  reads none that the document names in `xsi:schemaLocation`.
- The container image runs on Elixir 1.20.5 and Erlang/OTP 28.5.0.11, and the locked packages are
  releases with no known advisory (`mix hex.audit`).

### Fixed

- `EhKsef.Invoice.Builder.validate/2` and `EhKsef.Signer.XmlDSig` accept text outside ASCII. They
  refused every document with a Polish letter in it as not well-formed, and `sign/2` refused every
  certificate whose issuer has one in its name.
- The container image builds again: it copied the release from the name the package had before it
  became `eh_ksef`. A command run in the container is now `bin/eh_ksef`, not `bin/ksef`.

## [0.2.1] — 2026-10-27

### Added

- `EhKsef.Invoice.Payment` says whether the invoice was paid: `:status` (`:paid`,
  `:partially_paid`, `{:unknown, code}`, or `nil` when the invoice says nothing, which is not
  unpaid), `:paid_on` (for a payment in parts, the latest part's date), `:method` (from
  `FormaPlatnosci`, `:other` for `PlatnoscInna`, `{:unknown, code}` for a code this release
  does not know) and `:method_description`. `:partially_paid` carries no amounts: each part is
  in `:raw_xml`. A `Platnosc` holding only these, which gave `payment: nil` before, now gives
  a `%Payment{}` whose terms and account are `nil`.

### Fixed

- A line priced gross, as art. 106e(7) and (8) of the VAT Act allow a retailer, carries its
  gross unit price (`P_9B`) and gross value (`P_11A`) in `EhKsef.Invoice.Line`'s new
  `:gross_unit_price` and `:gross_amount`. Such a line had no price and no value at all,
  since only the net pair (`P_9A`, `P_11`) was read.

## [0.2.0] — 2026-10-27

### Changed

- **Breaking:** every word KSeF sends that this release does not know decodes to
  `{:unknown, word}` instead of `nil`, as `:invoice_type` below and `EhKsef.Permissions`
  already did ([#12](https://github.com/EmpoweredHouse/eh-ksef/issues/12)). `nil` now means
  only that KSeF sent nothing. This covers:
  - `EhKsef.Certificates.Certificate`'s `:status`, `:type` and `subject_identifier.type`.
    An unknown status read as `nil` passed for "no status", so a caller checking for
    `:blocked` or `:revoked` took the certificate for usable. Treat only `:active` as usable;
  - `EhKsef.Invoices.Metadata`'s `buyer.identifier_type` and `:invoicing_mode`;
  - `EhKsef.Tokens.Token`'s `:status`, the subject `:type` of `:author` and `:context`
    (a bare `:unknown` before, which lost the word), and `:permissions`, which dropped an
    unknown permission from the list and now keeps it.

  An atom-only pattern does not match `{:unknown, word}`, so a `case` over these fields with no
  tuple or catch-all clause now raises `CaseClauseError` on a word KSeF adds. Add a
  `{:unknown, word}` clause (or a catch-all) wherever you match them. The service renders such a
  value as KSeF's word, and its description no longer enumerates these fields.
- `EhKsef.Auth.SessionInfo`'s `:method` is `nil` when KSeF sent none, where it was
  `{:unknown, ""}`.

- **Breaking:** `EhKsef.Invoices.Metadata`'s `:invoice_type` is `{:unknown, code}` for a kind
  of invoice this release does not know, where it was `nil`, so an invoice of a kind KSeF added
  since is no longer indistinguishable from one KSeF gave no kind
  ([#11](https://github.com/EmpoweredHouse/eh-ksef/issues/11)).
  `nil` now means only that KSeF sent none. A caller that assumed an atom (`Atom.to_string/1`,
  a map of labels, a `case` with only atom clauses) fails on `{:unknown, code}`: add a tuple or
  catch-all clause, or read `invoice_type_code/1`, which gives KSeF's word for either. The service
  renders such a kind as KSeF's own word, as it renders any `{:unknown, word}` it serves.

### Added

- `EhKsef.Invoices.Metadata.invoice_type_code/1` gives KSeF's own word for an invoice's kind
  (`"Vat"`, `"KorZal"`, or an unknown kind's), for a caller that records KSeF's answer as KSeF
  wrote it, and `invoice_type_codes/0` every kind this release knows. `EhKsef.Invoices.Query`'s
  `:invoice_types` filter reads the same list.

### Fixed

- `EhKsef.Invoices.stream_metadata/4` and `EhKsef.Invoices.get/3` refresh the access token
  with the session's refresh token when it is about to expire, and once after a 401, then
  send the read again ([#10](https://github.com/EmpoweredHouse/eh-ksef/issues/10)). KSeF's
  access token lasts minutes, and a first sync under its request limits lasts hours, so a
  long read got a 401 partway through that looked like a refused credential. A 401 that
  survives the refresh, or a refused refresh, is still returned (raised, from the stream):
  that session is finished. The refresh itself is never retried, and a session with no
  refresh token is used as given. The stream keeps the refreshed token for its later pages;
  the caller's session is not changed.

## [0.1.1] — 2026-10-24

### Fixed

- `decimal` 3 is accepted beside 2 (`~> 2.0 or ~> 3.0`), so an application on `ecto_sql` 3.14,
  which requires `decimal` 3, can depend on the library. The tests pass on 3.2.0.

## [0.1.0] — 2026-10-24

### Added

- Initial project scaffolding.
- `EhKsef.Server.OpenAPI` now publishes a complete OpenAPI 3.1 description: every request
  and response carries a JSON Schema, parameters and media types are declared, and error
  responses name concrete status codes rather than `4XX`/`5XX`. `openapi-generator` and
  `openapi-typescript` produce a usable typed client from it. The document is assembled
  from `EhKsef.Server.OpenAPI.Registry`, and a test compares it against the router's
  routes in both directions.
- `mix eh_ksef.openapi` writes that description to `priv/openapi/eh-ksef-server.json`,
  which is committed so contract changes appear in review. `--check` fails on drift, and
  CI runs it.
- `GET /docs` renders the description as a browsable reference. The renderer is vendored
  in `priv/docs` and served from the service, so it works with no outbound network access
  and no third-party request from an operator's browser. Off by default; enable with
  `config :eh_ksef, EhKsef.Server, docs: true`.
- `EhKsef.Server.Validate` checks requests against the published description before they
  reach KSeF, rendering failures as RFC 7807 documents that name the offending field.
  `EhKsef.Server.Params` remains authoritative for semantic rules.
- `EhKsef.OpenAPI` — the KSeF API v2 endpoint table, generated from the bundled
  description by `mix eh_ksef.gen`: every operation's method, path, tag, KSeF summary, a
  derived documentation link, and the request limits KSeF publishes for it. A test
  asserts every documentation link written by hand in `lib/` is one the table also
  derives, so a KSeF revision that moves an operation cannot leave a stale link behind.
  The generator lives in `gen/`, is compiled only in `:dev`, and is not shipped.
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
- `EhKsef.Permissions` — reading permissions in three cuts (`query_personal_grants/4`,
  `query_entity_grants/4`, `query_person_grants/4`), plus `revoke/3` and the
  `operation_status/3` / `await_operation/4` pair that observes it. Revocation is
  asynchronous — KSeF answers 202 and reports the real outcome in an HTTP 200 body — so
  a failed operation returns an error rather than an `{:ok, _}` a caller would read as
  success. `EhKsef.Permissions.Identifier` is one vocabulary for the twenty-two
  identifier-type enums KSeF declares, which resolve to eight values; `AllPartners` and
  `System` are a type with no value, which is not the same as no identifier.
  `EhKsef.Permissions.Scope` stays separate from `t:EhKsef.Tokens.Token.permission/0`
  because a token cannot carry `:vat_ue_manage`. `EhKsef.Permissions.Page` names its
  field `:items` rather than `:permissions`, since the same page shape arrives under
  three different keys across the family.
- `EhKsef.Limits` gained the three endpoints that report what is *actually* in force
  for a context, alongside the constants it already documented: `context/2` (sending
  caps), `subject/2` (certificate ceilings) and `api_rates/2` (request rates in twelve
  metered categories). `EhKsef.Limits.ApiRates` decodes all twelve into named fields
  and collects the *names* of any category KSeF adds into `:unrecognized` — names, not
  values, so a category this version does not understand is visible without an unknown
  wire shape becoming part of the contract. `EhKsef.Limits.SessionLimits` passes the
  MB figures through unconverted, because the specification does not say whether it
  means 10⁶ or 2²⁰ bytes. Note that `GET /rate-limits` covers none of the `/auth/*`
  endpoints, which are metered separately — see `EhKsef.Limits.ApiRates`.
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
- Guides for authentication, permissions, certificates, fetching, sending, testing
  and the headless service.
- `EhKsef.Config` takes `:req_steps`, a list of functions from `Req.Request` to
  `Req.Request` (default `[]`). `EhKsef.HTTP.Req` now builds each request with
  `Req.new/1` and applies the steps in order before sending, so a `Req` plugin — an
  egress proxy, request signing, tracing — can be attached without replacing the
  transport. Headers, idempotency-aware retries and error normalization are unchanged.
- The permissions guide records that a bureau's company seal authenticates directly in
  a client's context once the client has granted the bureau's NIP `InvoiceRead` or
  `InvoiceWrite`; the indirect grant is needed only for the bureau's staff.

### Fixed

- `Enum.slice/2,3` over an `EhKsef.Tokens.TokenList` or an `EhKsef.Auth.SessionList` no
  longer raises `FunctionClauseError`. Both `Enumerable` implementations delegated
  `slice/1` to `Enumerable.List.slice/1`, which returns `{:error, Enumerable.List}` for
  a non-empty list — sending the slice to `Enumerable.List.reduce/3` with the wrapper
  struct, which has no matching clause. Every other `Enum` function was unaffected, as
  was slicing an empty page.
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

44 of the 59 endpoints in KSeF API v2. Authentication, certificates, KSeF tokens,
fetching, sending and the effective-limit reads are complete. Permissions are covered
for three of the eight grant queries plus revoking a common grant; granting, entity
roles, subunits, EU entities and revoking an authorization are not yet wrapped, nor is
Peppol.

### Changed

- `POST /v1/invoices` rejects a `form_code` or `wait` value outside the documented set.
  An unrecognised `form_code` previously fell back to `FA(3)` in silence — issuing a legal
  document under a schema the caller had not asked for. `page_size` and `page_offset` keep
  their existing leniency and still fall back to the default.
- Malformed JSON is answered with an RFC 7807 document rather than `Plug.Parsers`' own
  error body, so every 4xx matches what the description promises.
- **The minimum is now Elixir 1.18 and OTP 28**, raised from Elixir 1.15 / OTP 25.
  The older versions were advertised but did not work: `public_key` cannot ASN.1-encode
  `organizationIdentifier` (2.5.4.97) before OTP 28, so `EhKsef.Signer.TestCertificate`
  raises when sealing a company certificate. `EhKsef.Certificates.CSR` sidesteps this by
  encoding its DER by hand, which is why certificate *requests* worked and certificates
  did not. Declaring the real floor is honest; making the older versions work means
  hand-encoding the certificate DN too, which is worth doing separately.
- `mix eh_ksef.check_endpoints` takes its endpoint list from `EhKsef.OpenAPI` rather than
  re-parsing the bundled JSON, and so no longer uses the optional `:jason` dependency at
  all. It skips files that mention KSeF paths as data rather than calling them — without
  that, the generated table would have made it report every endpoint as implemented.
