# Authentication

KSeF separates two ideas that are easy to conflate:

- the **authenticating subject** — who you are, established by a signature or a token;
- the **context** — the taxpayer whose books you are working with.

An accountant with a personal qualified certificate authenticates as themselves and
works in the context of each client's NIP. KSeF checks that a permission links the two.
[Permissions](permissions.md) is about those links — how to see which of them exist,
and why an accounting bureau needs two grants rather than one.

```elixir
EhKsef.Context.nip("5265877635")
EhKsef.Context.internal_id("5265877635-00001")   # a subordinate unit
EhKsef.Context.nip_vat_ue("5265877635-DE123456789")
```

## The handshake

Authentication is asynchronous, in four steps:

```
1. POST /auth/challenge        a nonce, valid 10 minutes
2. POST /auth/xades-signature  submit a signature, or
   POST /auth/ksef-token       submit a sealed token
3. GET  /auth/{ref}            poll until KSeF finishes
4. POST /auth/token/redeem     exchange for the token pair
```

`EhKsef.Auth.authenticate/3` runs all four. It blocks while polling.

### Driving it yourself

A web handler that hands the document to a browser signing applet cannot block. Drive
the steps and keep the `EhKsef.Auth.Operation` between requests:

```elixir
{:ok, challenge} = EhKsef.Auth.challenge(config)

document =
  challenge
  |> EhKsef.Auth.TokenRequest.new(EhKsef.Context.nip(nip))
  |> EhKsef.Auth.TokenRequest.to_xml()

# ... the browser signs `document` and posts it back ...

{:ok, operation} = EhKsef.Credential.Certificate.submit(credential, challenge, config)
# store `operation`, return to the user

case EhKsef.Auth.status(config, operation) do
  {:ok, :completed} -> EhKsef.Auth.redeem(config, operation)
  {:ok, :pending} -> :keep_waiting
  {:error, error} -> {:error, error}
end
```

## Two traps worth knowing

**Failure is reported in the body.** `GET /auth/{referenceNumber}` answers HTTP 200
whether authentication succeeded or failed; the outcome is `status.code` in the body.
`EhKsef.Auth.status/3` interprets it, so you never see a success tuple for a rejected
signature.

**Tokens can be redeemed once.** `POST /auth/token/redeem` will not hand over the pair
a second time. Nothing in this library retries it, and neither should you: a retry
after a response that was actually delivered loses the session permanently.

## Sessions

```elixir
EhKsef.Session.valid?(session)        # is the access token still usable?
EhKsef.Session.refreshable?(session)  # can it be renewed without re-authenticating?
{:ok, session} = EhKsef.Auth.refresh(config, session)
```

A refresh rejected with 401 or 403 means the permission behind the session was
withdrawn. Retrying cannot help; authenticate again. `EhKsef.Error.reauth_required?/1`
tells them apart.

The access token lasts minutes (its `exp`), the refresh token up to seven days, and the
refresh token may be spent any number of times. `EhKsef.Invoices.stream_metadata/4` and
`EhKsef.Invoices.get/3` refresh for you when the token is about to expire, or after a
401, so a long read needs nothing from you. Other calls use the session as given.

KSeF caps concurrent sessions per context, so revoke what you finish with:

```elixir
:ok = EhKsef.Auth.revoke_current_session(config, session)
{:ok, open} = EhKsef.Auth.list_sessions(config, session)
```

## Signing options

`EhKsef.Signer.XmlDSig` produces an enveloped XAdES-BES signature in pure Elixir.

| Key | Algorithm | Notes |
| --- | --- | --- |
| RSA ≥ 2048 | `:rsa_pkcs1` (default), `:rsa_pss` | |
| EC P-256/384/521 | `:ecdsa` | Signature encoded as `r \|\| s`, per XMLDSig 1.1 |

```elixir
credential = %{credential | signer_options: [digest: :sha512, signature_algorithm: :rsa_pss]}
```

For a key you cannot export — a smartcard, an HSM, a remote signing service —
implement `EhKsef.Signer` and set `signer:` on the config.

### Test certificates

The `:test` environment accepts self-signed certificates:

```elixir
key = X509.PrivateKey.new_ec(:secp256r1)
certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Jan Kowalski/serialNumber=PNOPL-88102341294")
```

The subject must carry the identifier KSeF should read: `serialNumber` (2.5.4.5) for a
PESEL or NIP on a personal certificate, or `organizationIdentifier` (2.5.4.97) for a
company seal.
