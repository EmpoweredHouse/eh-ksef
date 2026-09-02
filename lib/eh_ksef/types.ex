defmodule EhKsef.Types do
  @moduledoc """
  Shared named types used across the whole library.

  Every public function in `EhKsef.*` spells its arguments with these types rather
  than a bare `t:String.t/0`. Two strings that mean different things — a NIP and a
  KSeF number, an access token and a refresh token — are different types here, so
  transposing them is a Dialyzer error rather than an HTTP 400 from the Ministry
  of Finance.

  These are *opaque-by-convention*, not `@opaque`: they are all binaries at
  runtime, and callers are free to build them from their own data.
  """

  @typedoc """
  Polish tax identification number (*Numer Identyfikacji Podatkowej*).

  Exactly 10 digits, no dashes or spaces. Validate with `EhKsef.Nip.valid?/1`.
  """
  @type nip :: String.t()

  @typedoc """
  KSeF invoice number, assigned by the system on successful acceptance.

  Format: `NIP-YYYYMMDD-XXXXXXXXXXXX-YY` (e.g. `"5265877635-20260901-01ABCDEF1234-7A"`).
  Validate with `EhKsef.Invoice.Number.validate/1`.
  """
  @type ksef_number :: String.t()

  @typedoc """
  Opaque reference number returned by asynchronous operations.

  Issued by authentication, certificate enrollments, sending sessions and invoice
  exports, and used to poll their status. Never parse it — treat it as opaque.
  """
  @type reference_number :: String.t()

  @typedoc """
  Short-lived JWT granting access to protected resources.

  Sent as `Authorization: Bearer <token>`. See `EhKsef.Session.claims/1` to inspect it.
  """
  @type access_token :: String.t()

  @typedoc """
  Longer-lived token used to mint a new `t:access_token/0` without re-authenticating.
  """
  @type refresh_token :: String.t()

  @typedoc """
  Temporary token identifying an in-flight authentication operation.

  Returned alongside a `t:reference_number/0` when authentication starts, and used
  to poll its status and redeem the final token pair.
  """
  @type authentication_token :: String.t()

  @typedoc """
  A long-lived secret generated in the KSeF web portal, used for token-based
  authentication instead of a qualified signature.

  See `EhKsef.Credential.KsefToken`.
  """
  @type ksef_token :: String.t()

  @typedoc """
  Nonce obtained from `POST /auth/challenge`, valid for 10 minutes.

  See `EhKsef.Limits.challenge_ttl/0`.
  """
  @type challenge :: String.t()

  @typedoc """
  Certificate serial number as returned by the KSeF certificate endpoints.
  """
  @type certificate_serial :: String.t()

  @typedoc """
  Identifier of a Ministry of Finance public key, used to tell the server which
  key a payload was encrypted with.

  It is the Base64-encoded SHA-256 digest of the certificate's DER
  `SubjectPublicKeyInfo`. See `EhKsef.KeyStore`.
  """
  @type public_key_id :: String.t()

  @typedoc """
  Which KSeF deployment to talk to.

  * `:test` — Release Candidate environment, accepts self-signed certificates.
  * `:demo` — pre-production, mirrors production configuration.
  * `:prod` — production; invoices here have full legal force.

  See `EhKsef.Config.base_url/1`.
  """
  @type environment :: :test | :demo | :prod

  @typedoc """
  How the authenticating subject relates to the invoices being queried.

  * `:subject1` — the seller (issuer).
  * `:subject2` — the buyer (recipient).
  * `:subject3` — a third party named on the invoice.
  * `:subject_authorized` — an entity authorized to access the invoice.
  """
  @type subject_type :: :subject1 | :subject2 | :subject3 | :subject_authorized

  @typedoc """
  Which date field a query or export filters and sorts on.

  * `:issue` — the date on the invoice itself (`P_1`).
  * `:invoicing` — when KSeF accepted the invoice.
  * `:permanent_storage` — when the invoice reached permanent storage.

  Use `:permanent_storage` for incremental sync; it is the only field guaranteed
  to move monotonically forward. See `EhKsef.Invoices.stream_metadata/3`.
  """
  @type date_type :: :issue | :invoicing | :permanent_storage

  @typedoc "Sort direction for paged queries."
  @type sort_order :: :asc | :desc

  @typedoc """
  Identifies the context (the entity) an operation is performed on behalf of.

  * `:nip` — a Polish taxpayer, by NIP.
  * `:internal_id` — a subordinate unit, by internal identifier.
  * `:nip_vat_ue` — an EU entity, by composite NIP + EU VAT identifier.
  * `:peppol_id` — a Peppol service provider.
  """
  @type context_type :: :nip | :internal_id | :nip_vat_ue | :peppol_id

  @typedoc """
  A KSeF certificate's purpose. A certificate has exactly one.

  * `:authentication` — for authenticating to KSeF (`keyUsage`: Digital Signature).
  * `:offline` — for signing offline-issued invoices' QR codes
    (`keyUsage`: Non-Repudiation). Cannot authenticate.
  """
  @type certificate_type :: :authentication | :offline

  @typedoc "Lifecycle state of a KSeF certificate."
  @type certificate_status :: :active | :blocked | :revoked | :expired

  @typedoc """
  Invoice schema in use.

  * `:fa2` — FA(2), accepted only on the TEST environment.
  * `:fa3` — FA(3), the current production schema.
  * `:fa_pef3` / `:fa_kor_pef3` — Peppol (PEF) variants.
  * `:fa_rr` — FA_RR, flat-rate farmer invoices.
  """
  @type form_code :: :fa2 | :fa3 | :fa_pef3 | :fa_kor_pef3 | :fa_rr

  @typedoc "Compression used for batch upload and export packages."
  @type compression :: :zip | :tar_gz

  @typedoc """
  Technical identifier of one granted permission — a 36-character UUID.

  Returned by the `/permissions/query/*` endpoints, and the only handle that
  identifies a grant to `EhKsef.Permissions.revoke/3`. Read a grant before revoking
  it; there is no way to name one by its subject and scope.
  """
  @type permission_id :: String.t()

  @typedoc """
  Whether a granted permission is in force.

  `:inactive` is not the same as revoked: an indirect grant lies dormant until the
  delegating grant behind it exists, and becomes `:active` without being re-granted.
  """
  @type permission_state :: :active | :inactive

  # There is deliberately no `result(t)` alias here. Specs in this library spell
  # `{:ok, term()} | {:error, EhKsef.Error.t()}` out in full: several functions
  # return a three-element tuple or a bare `:ok`, so one alias would not cover the
  # API, and a half-applied one is worse than none.
end
