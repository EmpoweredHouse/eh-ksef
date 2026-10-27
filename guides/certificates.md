# KSeF certificates

A KSeF certificate carries the **identity** of the subject that requested it — usually
a PESEL or NIP. It conveys **no permissions** and is **not bound to a context**:
permissions live in KSeF's own model and are checked at authentication. So the same
certificate works for every context its subject may act in.

Two types exist, and a certificate has exactly one:

| Type | Purpose | `keyUsage` |
| --- | --- | --- |
| `:authentication` | Authenticating to KSeF | Digital Signature |
| `:offline` | Signing offline invoices' QR codes | Non-Repudiation |

An `:offline` certificate cannot authenticate, and vice versa.

## Enrolling

**Requires a session authenticated by signature.** A KSeF-token session cannot request
a certificate, because the enrolment data is derived from the certificate you signed
with — and there isn't one.

```elixir
{:ok, limits} = EhKsef.Certificates.limits(config, session)

if limits.can_request? do
  {:ok, certificate, private_key} =
    EhKsef.Certificates.request(config, session, name: "Billing integration")
end
```

`request/3` fetches the subject data, generates a key and CSR, submits it, waits, and
retrieves the certificate.

### Keep the private key

KSeF never sees it and cannot reissue it. Losing it makes the certificate useless.

```elixir
# Create the file and lock it down before the key bytes reach the disk.
File.touch!("ksef.key")
File.chmod!("ksef.key", 0o600)
File.write!("ksef.key", X509.PrivateKey.to_pem(private_key))
```

Treat it as you would any production secret: a secrets manager, an encrypted volume,
or an HSM — not a repository.

### Driving the steps

```elixir
{:ok, data} = EhKsef.Certificates.enrollment_data(config, session)
{:ok, csr, private_key} = EhKsef.Certificates.CSR.build(data, key_type: :ec)
{:ok, enrollment} = EhKsef.Certificates.enroll(config, session, csr, name: "Billing")
{:ok, issued} = EhKsef.Certificates.await(config, session, enrollment)
{:ok, [certificate]} = EhKsef.Certificates.retrieve(config, session, [issued.certificate_serial_number])
```

The distinguished name comes from `enrollment_data/2` and must be used unchanged;
`EhKsef.Certificates.CSR` offers no way to alter it, because KSeF rejects any deviation.

EC P-256 is the default and what the Ministry recommends; RSA-2048 is also accepted.

## Managing

```elixir
{:ok, certificates, _has_more?} = EhKsef.Certificates.query(config, session, status: :active)

{:ok, expiring, _more?} =
  EhKsef.Certificates.query(config, session,
    status: :active,
    expires_after: DateTime.add(DateTime.utc_now(), 30, :day)
  )

:ok = EhKsef.Certificates.revoke(config, session, serial, reason: :key_compromise)
```

A certificate's `:status` is `:active`, `:blocked`, `:revoked` or `:expired`, or
`{:unknown, word}` for a state KSeF adds after this release. Treat only `:active` as
usable: an unknown state is not a missing one.

Revocation is permanent, and unavailable to a token-authenticated session. Use
`:key_compromise` when the private key may have leaked — the reason is recorded, and
it is worth recording accurately.

## Using one to authenticate

```elixir
credential =
  EhKsef.Credential.Certificate.new(
    nip: nip,
    key: File.read!("ksef.key") |> X509.PrivateKey.from_pem!(),
    certificate: File.read!("ksef.crt") |> X509.Certificate.from_pem!()
  )

{:ok, session} = EhKsef.Auth.authenticate(config, credential)
```

This is the usual arrangement for an unattended integration that needs the signature
path: obtain a KSeF certificate once with a qualified signature, then authenticate
with the KSeF certificate from then on.

## A note on encoding

The CSR is built with a hand-rolled DER encoder rather than `X509.CSR.new/2`. OTP's
ASN.1 module resolves X.500 attribute types through a closed table and cannot encode
`organizationIdentifier` (2.5.4.97), which every company-seal enrolment requires. The
encoder is internal, covers only what PKCS#10 needs, and is cross-verified against
OpenSSL in the test suite.
