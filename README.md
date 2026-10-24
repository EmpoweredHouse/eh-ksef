# eh_ksef

[![Hex.pm](https://img.shields.io/hexpm/v/eh_ksef.svg)](https://hex.pm/packages/eh_ksef)
[![Hexdocs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/eh_ksef)
[![CI](https://github.com/EmpoweredHouse/eh-ksef/actions/workflows/ci.yml/badge.svg)](https://github.com/EmpoweredHouse/eh-ksef/actions/workflows/ci.yml)
[![License](https://img.shields.io/hexpm/l/eh_ksef.svg)](LICENSE)

An Elixir client for **KSeF** — Poland's *Krajowy System e-Faktur*, the national
e-invoicing system — speaking version 2 of its API.

It covers the three things an integration actually needs: **authenticating**,
**managing KSeF certificates**, and **fetching and sending invoices**. Signing,
encryption, the paging protocol and the export cipher are all handled, so you write
business logic rather than XAdES.

```elixir
config = EhKsef.new(environment: :test)
credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: token)

{:ok, session} = EhKsef.Auth.authenticate(config, credential)

config
|> EhKsef.Invoices.stream_metadata(session, subject_type: :buyer, date_from: since)
|> Stream.each(&store/1)
|> Stream.run()
```

## Installation

```elixir
def deps do
  [{:eh_ksef, "~> 0.1"}]
end
```

No external binaries are required — no `xmlsec1`, no `openssl` CLI. Signing and
cryptography use OTP's `:crypto` and `:public_key`.

Requires Elixir 1.18+ and OTP 28+. The floor is set by OTP's ASN.1 encoder: before
OTP 28 it cannot encode `organizationIdentifier` (2.5.4.97), which every company
certificate needs.

## Table of contents

- [Getting started](#getting-started) · [Authenticating](#authenticating)
- [Fetching invoices](#fetching-invoices) · [Sending invoices](#sending-invoices)
- [Displaying invoices](#displaying-invoices) · [KSeF certificates](#ksef-certificates)
- [Environments](#environments) · [Configuration](#configuration)
- [Testing](#testing) · [Observability](#observability)
- [Swapping implementations](#swapping-implementations)
- [Headless service](#headless-service)
- [What is covered](#what-is-covered) · [Security notes](#security-notes)

## Getting started

Everything takes a `EhKsef.Config` as its first argument. There is no global state, so
one VM can serve several environments and several taxpayers side by side.

```elixir
config = EhKsef.new(environment: :test)
```

| Module | What it does |
| --- | --- |
| `EhKsef.Auth` | Authentication and session lifecycle |
| `EhKsef.Certificates` | KSeF certificate enrolment, retrieval and revocation |
| `EhKsef.Invoices` | Searching, downloading and exporting invoices |
| `EhKsef.Sending` | Sending invoices, and retrieving UPO |
| `EhKsef.Permissions` | Reading and revoking permissions |
| `EhKsef.Tokens` | KSeF token lifecycle |
| `EhKsef.Limits` | KSeF's published limits, and the ones in force for your context |
| `EhKsef.Invoice.Parser` / `EhKsef.Invoice.Builder` | FA(2)/FA(3) XML in and out |
| `EhKsef.Error` | One normalized error type for every failure |

## Authenticating

KSeF offers two ways to prove who you are, and they are not equivalent.

### With a KSeF token

The simpler option, and the usual choice for an unattended integration. Generate a
token once in the [KSeF portal](https://ksef.mf.gov.pl), store it, and use it:

```elixir
credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: System.fetch_env!("KSEF_TOKEN"))

{:ok, session} = EhKsef.Auth.authenticate(config, credential)
```

The token is never sent in the clear — it is sealed with the Ministry of Finance's
public key, together with the challenge timestamp as a nonce.

> **A token session cannot manage certificates.** Certificate enrolment derives its
> subject data from the certificate you signed with, so there is nothing to derive it
> from here. Use a signature for that.

### With a qualified signature

Sign the authentication document with a qualified certificate, a Trusted Profile, or
a [KSeF certificate](#ksef-certificates):

```elixir
credential =
  EhKsef.Credential.Certificate.new(
    nip: "5265877635",
    key: File.read!("key.pem") |> X509.PrivateKey.from_pem!(),
    certificate: File.read!("cert.pem") |> X509.Certificate.from_pem!()
  )

{:ok, session} = EhKsef.Auth.authenticate(config, credential)
```

The XAdES-BES signature is produced in pure Elixir and verified in CI against
`xmlsec1`, an independent implementation. RSA (PKCS#1 v1.5 and PSS) and ECDSA on
P-256, P-384 and P-521 are all supported.

On the `:test` environment, self-signed certificates are accepted, so integration
tests need no qualified certificate.

### Keeping a session alive

`EhKsef.Auth.authenticate/3` blocks while KSeF processes the handshake. For a
long-running integration, `EhKsef.Session.Server` keeps a session fresh in the
background:

```elixir
{:ok, _pid} =
  EhKsef.Session.Server.ensure_started(key: {:org, 42}, config: config, credential: credential)

{:ok, config, session} = EhKsef.Session.Server.fetch({:org, 42})
```

`fetch/2` hands back the config the session was authenticated against, together with
the session. Every call takes both, and pairing a session with a config from
elsewhere — a `:prod` config against a `:test` session — is a mistake nothing here
would catch. Use `session/1` when you already hold the right config.

It refreshes ahead of expiry, re-authenticates when KSeF withdraws a permission, and
revokes on close — KSeF caps concurrent sessions per taxpayer, so abandoning them
eventually locks you out.

For a web handler that hands the document to a browser signing applet, drive the
steps yourself: `challenge/1`, then `EhKsef.Credential.authenticate/3`, then `status/3`
and `redeem/3`.

## Fetching invoices

### Searching

```elixir
{:ok, page} =
  EhKsef.Invoices.query_metadata(config, session,
    subject_type: :buyer,   # your purchases; :seller for your sales
    date_from: ~D[2026-08-01],
    date_to: ~D[2026-08-31]
  )

page.invoices |> Enum.map(& &1.ksef_number)
```

### Syncing everything

`stream_metadata/4` returns a lazy stream and handles the parts that are easy to get
wrong:

```elixir
config
|> EhKsef.Invoices.stream_metadata(session,
     subject_type: :buyer,
     date_from: last_cursor,
     date_type: :permanent_storage
   )
|> Stream.each(&store/1)
|> Stream.run()
```

> **Use `:permanent_storage` for incremental sync.** It is the only date that moves
> monotonically forward. An invoice issued last week can reach KSeF today, so a cursor
> over `:issue` or `:invoicing` steps silently past late arrivals.

The stream advances the page offset while `hasMore` is set, re-anchors the date range
when KSeF signals `isTruncated` (its 10 000-record cap, which no amount of paging can
get past), chunks ranges wider than the ~3 months KSeF accepts, and guarantees the
cursor only ever moves forward.

If a request fails mid-stream it **raises** rather than ending quietly — a silent stop
would look exactly like "no more invoices", which is the one failure mode a sync must
not have.

### Downloading

```elixir
{:ok, xml, invoice} = EhKsef.Invoices.get_and_parse(config, session, ksef_number)

invoice.number        #=> "FV/2026/09/001"
invoice.gross_amount  #=> #Decimal<1230.00>
invoice.lines         #=> [%EhKsef.Invoice.Line{...}]
```

The XML comes back alongside the struct rather than instead of it: it is the document
KSeF issued, and the parser covers FA(3)'s common path rather than all of it. Store the
XML, index the struct. `get/3` returns the XML alone.

For many invoices at once, export them as an encrypted package instead of fetching
one at a time:

```elixir
{:ok, export} = EhKsef.Invoices.export(config, session, filters)
{:ok, ready} = EhKsef.Invoices.await_export(config, session, export)
{:ok, package} = EhKsef.Invoices.download_export(config, ready)

package.invoices    #=> %{ksef_number => xml}
package.metadata    #=> [%EhKsef.Invoices.Metadata{}]
package.truncated?  #=> false
```

Each part's ciphertext hash is checked **before** decryption and its plaintext hash
after, so a corrupt download is reported as corruption rather than as a decryption
failure.

> **KSeF does not store your AES key.** Without it the package is unreadable, with no
> recovery. The key rides on the export — `export.encryption` — so it cannot be
> dropped by accident; persist it if the download happens in another process or a
> later run.

## Sending invoices

```elixir
{:ok, result} = EhKsef.Sending.send_all(config, session, [invoice_xml])

result.accepted   #=> [%EhKsef.Sending.InvoiceStatus{ksef_number: "5265877635-2026..."}]
result.rejected   #=> []
result.upo        #=> the collective UPO XML
```

`send_all/4` opens a session, submits, closes, waits for validation and collects the
UPO — five steps in an order that matters, since the UPO exists only after the close
and the KSeF numbers only after validation.

> **Acceptance is not validation.** A session can close successfully with some of its
> invoices rejected, so check `result.rejected` even on `{:ok, _}`. Validation is
> asynchronous and can reject an invoice minutes after KSeF took it.

Store the UPO **XML**, not just the parsed struct — the signature is what makes it
evidence.

```elixir
{:ok, upo} = EhKsef.UPO.parse(result.upo)
```

Drive the steps yourself when you need to send invoices as they are issued rather
than in one go:

```elixir
{:ok, sending} = EhKsef.Sending.open_interactive(config, session)
{:ok, submitted} = EhKsef.Sending.send_invoice(config, session, sending, invoice_xml)
:ok = EhKsef.Sending.close(config, session, sending)
{:ok, info} = EhKsef.Sending.await(config, session, sending)
```

Bulk sending uses a batch session — see [`guides/sending-invoices.md`](guides/sending-invoices.md).

### Building invoice XML

You can pass any well-formed FA XML to `send_invoice/5`. For the ordinary domestic VAT
invoice, there is a builder:

```elixir
{:ok, xml} =
  EhKsef.Invoice.Builder.build(
    number: "FV/2026/09/001",
    issue_date: ~D[2026-09-01],
    seller: [nip: "5265877635", name: "Acme sp. z o.o."],
    buyer: [nip: "1234567890", name: "Klient S.A."],
    lines: [
      [description: "Usługi programistyczne", unit: "godz.", quantity: "10",
       unit_price: "100.00", net_amount: "1000.00", vat_rate: "23"]
    ],
    due_date: ~D[2026-09-15]
  )
```

It derives the VAT summary and gross total from the lines, and **refuses float
amounts** — rounding an invoice total through a float is how a penny goes missing.
FA(3) has hundreds of optional elements and this covers the common path; for anything
else, generate the XML yourself.

Whichever way the XML is produced, check it against the schema before sending. KSeF
validates *after* accepting the document, so a schema error comes back minutes later
as a rejected invoice rather than as a failed request:

```elixir
:ok = EhKsef.Invoice.Builder.validate(xml, schema: "priv/schemas/FA3.xsd")
```

Errors name the element: `Faktura/Fa/P_2: missing mandatory element`. The XSD is not
bundled — see [Configuration](#configuration).

## KSeF tokens

A token authenticates without a signature, which suits unattended integrations.
It carries a fixed set of permissions and is returned **exactly once** — there is
no endpoint that reads the secret back.

```elixir
{:ok, generated} =
  EhKsef.Tokens.generate(config, session,
    permissions: [:invoice_read, :invoice_write],
    description: "Nightly invoice sync"
  )

# Store it now; `list/3` and `status/3` return metadata only.
MyApp.Vault.put("ksef_token", generated.token)

# A fresh token is :pending and is refused until KSeF activates it.
{:ok, token} = EhKsef.Tokens.await(config, session, generated)
true = EhKsef.Tokens.Token.usable?(token)

credential = EhKsef.Tokens.Generated.to_credential(generated, nip: nip)
{:ok, session} = EhKsef.Auth.authenticate(config, credential)
```

Listing pages with a continuation token, and revocation is permanent:

```elixir
{:ok, page} = EhKsef.Tokens.list(config, session, status: :active)
:ok = EhKsef.Tokens.revoke(config, session, generated.reference_number)
```

The secret is redacted from `inspect/2`, so it will not surface in a log line or
crash dump by accident.

> The Ministry's guide states that generating a token requires signature
> authentication. Measured against TEST, that is **not** enforced: a token
> carrying `:credentials_manage` can create another. Treat it as intended policy,
> not a security boundary.

## QR codes and offline invoicing

An invoice that reaches its recipient outside KSeF — a PDF, a printout — carries a
QR code so anyone can check it. `EhKsef.QR` builds the links; rendering them as images
needs the optional `eqrcode` dependency.

```elixir
# KOD I — on every invoice: verify and download it from KSeF.
url = EhKsef.QR.invoice_url(config, seller_nip, issue_date, invoice_xml)
{:ok, png} = EhKsef.QR.png(url)

# Beneath the code: the KSeF number once assigned, "OFFLINE" until then.
label = EhKsef.QR.label(ksef_number)
```

Invoices issued in an offline mode carry a second code proving who issued them. It is
signed with an **`:offline`** KSeF certificate — an `:authentication` one is refused:

```elixir
{:ok, url} =
  EhKsef.QR.certificate_url(config, invoice_xml,
    context: EhKsef.Context.nip(nip),
    seller_nip: nip,
    serial_number: certificate.serial_number,
    key: private_key
  )
```

Send an offline invoice with `offline_mode: true`; KSeF also assigns the mode itself
when the issue date precedes acceptance.

```elixir
{:ok, submitted} =
  EhKsef.Sending.send_invoice(config, session, sending, xml, offline_mode: true)
```

The QR host differs per environment (`qr-test`, `qr-demo`, `qr`) and is separate from
the API host. See [Kody QR](https://github.com/CIRFMF/ksef-api/blob/main/kody-qr.md).

## Displaying invoices

This library reads and writes invoice XML; it does not render it for people to look
at, and that is a deliberate boundary rather than a gap.

The Ministry of Finance never mandated a visual standard for e-invoices — what an
invoice looks like is up to the software. The closest thing to a reference is the
ministry's own renderer, [CIRFMF/ksef-pdf-generator](https://github.com/CIRFMF/ksef-pdf-generator)
(MIT, TypeScript, `pdfmake`): it produces the layout the government portal shows, for
FA(1), FA(2), FA(3) and UPO. There is no stylesheet or template to lift out of it —
the layout is written in its TypeScript — so matching the official look means running
its code.

The practical arrangement is to run it as a sidecar and hand it the XML this library
fetched. [appunite/ksef-pdf-generator](https://github.com/appunite/ksef-pdf-generator)
is a fork that wraps it in an HTTP server for exactly that, with `POST /generate/pdf`,
`POST /generate/html` and `GET /health`, published as a container image. The KSeF
number and the QR code go in as `X-KSeF-Number` and `X-KSeF-QRCode` headers — and
`EhKsef.QR` produces that second one:

```elixir
url = EhKsef.QR.invoice_url(config, seller_nip, issue_date, xml)

Req.post!("http://ksef-pdf:3001/generate/html",
  body: xml,
  headers: [{"content-type", "application/xml"}, {"x-ksef-number", ksef_number}, {"x-ksef-qrcode", url}]
)
```

Rendering locally instead — XSLT, or hand-written templates — is a road worth knowing
is already mapped: it was tried, and abandoned, because the output did not match the
government portal and because tracking the ministry's stylesheets became its own
maintenance job.

## KSeF certificates

A KSeF certificate is issued by KSeF itself. It is not a qualified certificate, but it
is honoured for authentication — which makes it the practical way to run an unattended
integration that needs the signature path.

```elixir
# Requires a session authenticated by signature, not by token.
{:ok, limits} = EhKsef.Certificates.limits(config, session)

{:ok, certificate, private_key} =
  EhKsef.Certificates.request(config, session, name: "Billing integration")

File.write!("ksef.key", X509.PrivateKey.to_pem(private_key))
{:ok, pem} = EhKsef.Certificates.Certificate.to_pem(certificate)
File.write!("ksef.crt", pem)
```

> **Keep the private key.** KSeF never sees it and cannot reissue it. Lose it and the
> certificate is useless.

The distinguished name comes from `GET /certificates/enrollments/data` and cannot be
overridden — KSeF rejects any deviation, and the API gives you no way to introduce one.

## Environments

| Environment | Host | Schemas | Notes |
| --- | --- | --- | --- |
| `:test` | `api-test.ksef.mf.gov.pl` | FA(2), FA(3), PEF | Accepts self-signed certificates |
| `:demo` | `api-demo.ksef.mf.gov.pl` | FA(3), PEF | Mirrors production configuration |
| `:prod` | `api.ksef.mf.gov.pl` | FA(3), PEF | Invoices have full legal force |

`:test` accepts self-signed certificates, which means its data is **shared between
integrators**. Never send real taxpayer data there.

## Configuration

`EhKsef.Config.new/1` validates its options and documents them in
[the API reference](https://hexdocs.pm/eh_ksef/EhKsef.Config.html). The ones you are most
likely to reach for:

```elixir
EhKsef.Config.new(
  environment: :prod,
  receive_timeout: 30_000,
  max_retries: 2
)
```

**Reacting to a rate limit is automatic and always on.** An HTTP 429 becomes
`%EhKsef.Error{kind: :rate_limited, retry_after: seconds}`, and a retryable request is
retried after the delay KSeF asks for in `retry-after`, falling back to exponential
backoff with jitter. You do not configure anything for that.

*Staying under* the limit in the first place is the separate, opt-in job of
`:rate_limiter`, whose default does not throttle. See
[Swapping implementations](#swapping-implementations).

Retries only ever apply to idempotent requests. Authentication, token redemption and
token refresh are never retried, because each consumes single-use state and a retry
can destroy a session you already hold. A 429 on one of those is therefore a hard
failure — the reason pacing is worth doing rather than only reacting.

A `Req` plugin — one that routes requests through an egress proxy, say — needs the built
request rather than an option, so it goes in `:req_steps`. Each function takes a
`Req.Request` and returns one, and runs on every request after the library's own
options; headers, retries and error handling are unchanged:

```elixir
EhKsef.Config.new(environment: :prod, req_steps: [&MyApp.Egress.attach/1])
```

One setting lives outside `EhKsef.Config`, because the function that uses it —
`EhKsef.Invoice.Builder.validate/2` — talks to no server and takes no config:

```elixir
config :eh_ksef, fa_schema: "priv/schemas/schemat_FA(3)_v1-0E.xsd"
```

The FA XSD is deliberately **not** bundled. It is a ~450 KB government file on its own
release cycle, and shipping a copy would hand a stale schema to anyone who upgrades
this package without changing their invoices. Take it from the
[Ministry of Finance repository](https://github.com/CIRFMF/ksef-docs/tree/main/faktury/schemy/FA)
and either set it here or pass `schema:` per call.

## Testing

Everything is stubbable without a network. `EhKsef.Config`'s `:http_options` are
passed straight to the transport, so `Req.Test` intercepts every call:

```elixir
config = EhKsef.Config.new(environment: :test, http_options: [plug: {Req.Test, EhKsef}])

Req.Test.stub(EhKsef, fn conn ->
  Req.Test.json(conn, %{"challenge" => "20260901-CR-ABC", "timestampMs" => 1_756_704_000_000})
end)
```

Every other I/O edge — signing, crypto, key retrieval, token storage, rate
limiting — is a behaviour with a Mox-friendly contract. See
[the testing guide](guides/testing.md).

```bash
mix test              # offline: unit, property and doctests
mix test.integration  # adds end-to-end tests against the real TEST environment
mix precommit         # compile --warnings-as-errors, format, credo, test
```

The integration suite needs **no credentials**: TEST accepts self-signed
certificates, so each run mints its own identity and authenticates over XAdES.

## Observability

The library **never writes to your logs**. Everything is published through
`:telemetry`:

```elixir
:telemetry.attach("ksef", [:eh_ksef, :request, :stop], &MyApp.Metrics.handle/4, nil)
```

Metadata carries the method, path, environment, status, result and error kind. If you
do want request logs, `EhKsef.Telemetry.attach_default_logger/1` provides them.

## Swapping implementations

Every I/O edge is a behaviour with a working default. That is what makes the library
testable without a network, and adaptable to an HSM or your own storage.

| Option | Behaviour | Default |
| --- | --- | --- |
| `:http` | `EhKsef.HTTP` | `EhKsef.HTTP.Req` |
| `:signer` | `EhKsef.Signer` | `EhKsef.Signer.XmlDSig` |
| `:crypto` | `EhKsef.Crypto` | `EhKsef.Crypto.Default` |
| `:key_store` | `EhKsef.KeyStore` | `EhKsef.KeyStore.API` |
| `:token_store` | `EhKsef.TokenStore` | `EhKsef.TokenStore.ETS` |
| `:rate_limiter` | `EhKsef.RateLimiter` | `EhKsef.RateLimiter.None` |

Signing behind an HSM, for instance:

```elixir
defmodule MyApp.HSMSigner do
  @behaviour EhKsef.Signer

  @impl true
  def sign(document, opts), do: MyApp.HSM.sign_xades(document, opts)
end

EhKsef.Config.new(environment: :prod, signer: MyApp.HSMSigner)
```

Sessions are stored in memory by default. To keep them across restarts, implement
`EhKsef.TokenStore` — and encrypt the refresh token at rest, since it grants continued
access to a taxpayer's invoices.

## Headless service

For a system not written in Elixir, the library ships an optional JSON front end:

```bash
KSEF_NIP=5265877635 KSEF_TOKEN=... KSEF_SERVER_API_KEY=... mix eh_ksef.server
```

```bash
curl -H "Authorization: Bearer $KSEF_SERVER_API_KEY" \
     -H "Content-Type: application/xml" \
     --data-binary @invoice.xml \
     "http://localhost:4000/v1/invoices?wait=true"
```

It serves **one taxpayer**, keeps the session fresh itself, and returns RFC 7807 errors
in the same shape KSeF uses.

It publishes a complete OpenAPI 3.1 description at `GET /openapi.json` — schemas and all,
so `openapi-generator` produces a typed client — validates incoming requests against it,
and renders it as a browsable reference at `GET /docs`. The same document is committed at
`priv/openapi/eh-ksef-server.json`.

The same service ships as a container — the
[`Dockerfile`](https://github.com/EmpoweredHouse/eh-ksef/blob/main/Dockerfile) builds a release
of it, configured entirely from the environment:

```bash
docker build -t eh_ksef .
docker run --rm -p 4000:4000 \
  -e KSEF_NIP=5265877635 -e KSEF_TOKEN=... -e KSEF_SERVER_API_KEY=... eh_ksef
```

`:plug` and `:bandit` are optional dependencies, so using the library alone pulls
neither. See [`guides/server.md`](guides/server.md).

## What is covered

Of the 59 endpoints in KSeF API v2, **44** are implemented:

| Area | Status |
| --- | --- |
| Authentication and sessions | ✅ complete |
| KSeF certificates | ✅ complete |
| KSeF tokens | ✅ complete |
| Fetching invoices | ✅ complete |
| Sending invoices, UPO | ✅ complete |
| Public keys | ✅ complete |
| Permissions (`/permissions/*`) | 🔄 3 of the 8 grant queries, and revoking a common grant; the other queries, revoking an authorization, and granting are planned |
| Reading effective limits (`/rate-limits`, `/limits/*`) | ✅ complete |
| Peppol (`/peppol/query`) | ⏳ planned |

`mix eh_ksef.check_endpoints` diffs what is implemented against `EhKsef.OpenAPI`, the
endpoint table generated from the bundled `priv/openapi/ksef-v2.json`, so this table
cannot quietly go stale. `EhKsef.OpenAPI` also carries each endpoint's documentation link
and the request limits KSeF publishes for it.

## Security notes

- **Secrets are redacted from `inspect/2`** on every struct that holds one — private
  keys, KSeF tokens, access and refresh tokens, AES keys — so they stay out of logs,
  crash dumps and error trackers. This is tested.
- **Refresh tokens are long-lived credentials.** Encrypt them at rest.
- **Private keys never leave your machine.** KSeF sees only certificates and CSRs.
- **The headless service holds a live session** and can issue invoices in the
  taxpayer's name. Run it on a private network, behind TLS.
- **Ministry of Finance keys rotate.** `EhKsef.KeyStore.API` handles it; call
  `EhKsef.KeyStore.refresh/1` if a `publicKeyId` is ever rejected.

## Contributing

Bug reports and pull requests are welcome. `mix precommit` runs the same checks CI
does. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Reference

- [KSeF API v2 documentation](https://api.ksef.mf.gov.pl/docs/v2/index.html)
- [Ministry of Finance integration guides](https://github.com/CIRFMF/ksef-api)
- [KSeF taxpayer portal](https://ksef.mf.gov.pl)

## License

MIT. See [LICENSE](LICENSE).
