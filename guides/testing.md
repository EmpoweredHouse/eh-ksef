# Testing

No test in this library's own suite touches the network, and yours need not either.

## Intercepting HTTP

`KSeF.Config`'s `:http_options` are passed to `Req` untouched, so `Req.Test` works
directly — no mocking library, no behaviour to implement:

```elixir
defmodule MyApp.KSeFCase do
  use ExUnit.CaseTemplate

  setup tags do
    if tags[:async], do: Req.Test.set_req_test_to_private(), else: Req.Test.set_req_test_to_shared()

    config = KSeF.Config.new(environment: :test, http_options: [plug: {Req.Test, KSeF}])

    {:ok, config: config}
  end
end
```

```elixir
test "stores fetched invoices", %{config: config} do
  Req.Test.stub(KSeF, fn conn ->
    assert conn.request_path == "/v2/invoices/query/metadata"
    Req.Test.json(conn, %{"invoices" => [%{"ksefNumber" => "5265877635-20260901-01ABCDEF1234-7A"}]})
  end)

  assert {:ok, page} = KSeF.Invoices.query_metadata(config, session, filters)
  assert length(page.invoices) == 1
end
```

Because the stub is a plug, you can assert on what was sent — the path, headers, and
body — not just on what comes back. That is usually the more valuable half.

## Crypto without a network

`KSeF.KeyStore.Static` stands in for the Ministry of Finance keys:

```elixir
{certificate, private_key} = KSeF.KeyStore.Static.self_signed(:symmetric_key_encryption)
:ok = KSeF.KeyStore.Static.put_certificates([certificate])

config = KSeF.Config.new(environment: :test, key_store: KSeF.KeyStore.Static)
```

It returns the private key too, so a test can decrypt what the library sealed and check
it is what was meant:

```elixir
unwrapped =
  :public_key.decrypt_private(encryption.encrypted_key, private_key,
    rsa_padding: :rsa_pkcs1_oaep_padding, rsa_oaep_md: :sha256, rsa_mgf1_md: :sha256)

assert unwrapped == encryption.key
```

`put_certificates/1` is **process-local**, so async tests do not collide. Code running
in another process — `KSeF.Session.Server`, for instance — needs application config
instead:

```elixir
Application.put_env(:ksef, KSeF.KeyStore.Static, certificates: [certificate])
```

## Signing

Signing is real in tests; there is no need to stub it. `KSeF.Signer.XmlDSig` needs only
a key and a certificate, and self-signed ones work:

```elixir
key = X509.PrivateKey.new_ec(:secp256r1)
certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Test")

{:ok, signed} = KSeF.Signer.XmlDSig.sign(document, key: key, certificate: certificate)
assert :ok = KSeF.Signer.XmlDSig.verify(signed, certificate)
```

To bypass signing entirely — because RSA key generation is slow, say — swap the signer:

```elixir
Mox.defmock(MyApp.SignerMock, for: KSeF.Signer)

Mox.expect(MyApp.SignerMock, :sign, fn document, _opts -> {:ok, document} end)
config = KSeF.Config.new(environment: :test, signer: MyApp.SignerMock)
```

## Fixtures

FA(2) and FA(3) fixtures live in `test/support/fixtures/`. `KSeF.Invoice.Builder`
generates valid FA(3) for a test, which is often easier than maintaining a fixture:

```elixir
xml =
  KSeF.Invoice.Builder.build!(
    number: "FV/TEST/1",
    issue_date: Date.utc_today(),
    seller: [nip: "5265877635", name: "Acme"],
    buyer: [nip: "1234567890", name: "Klient"],
    lines: [[description: "Usługa", net_amount: "100.00", vat_rate: "23"]]
  )
```

## Against the real TEST environment

The repository ships an end-to-end suite in `test/integration/`. It is tagged
`:integration` and excluded from a normal run, so `mix test` stays offline and
needs no credentials:

```bash
mix test.integration
```

**No secrets are required.** TEST accepts self-signed certificates in place of
qualified ones, so each run mints its own identity with
`KSeF.Signer.TestCertificate` and authenticates over the XAdES path. Set
`KSEF_NIP` only if you want to pin a particular context; otherwise a random NIP
is drawn per run.

What it exercises:

| File | Flow |
| --- | --- |
| `auth_integration_test.exs` | Challenge, XAdES authentication with EC and RSA keys and with a company seal, token refresh, session listing and revocation, and the rejection paths |
| `certificates_integration_test.exs` | Limits, enrolment data, CSR, enrolment, polling, retrieval, query, revocation |
| `invoices_integration_test.exs` | Build FA(3), encrypt, send, poll to acceptance, UPO, fetch by KSeF number, metadata query, encrypted export and decryption |

This is the only place where the XAdES signature, the AES-256-CBC/RSA-OAEP
envelope and the FA(3) document are judged by KSeF rather than by our own
assertions. All four bugs listed under "Fixed" in the changelog for this suite
were invisible to a fully green offline run.

Writing your own:

```elixir
defmodule MyApp.KSeFIntegrationTest do
  use KSeF.IntegrationCase

  test "does something real", %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    assert {:ok, _limits} = KSeF.Certificates.limits(config, session)
  end
end
```

`KSeF.IntegrationCase` gives you `authenticate!/3` (which revokes the session on
exit), `sample_invoice/2` and `await!/3` for polling KSeF's asynchronous
operations.

Three cautions, two of them from the Ministry of Finance:

- TEST accepts self-signed certificates, so **many integrators can authenticate
  into the same company context**. Its data is shared — use random NIPs and never
  real taxpayer data.
- TEST is maintained daily between 16:00 and 18:00 Polish time, when failures may
  not be yours.
- Authentication is rate-limited per source address. The case template paces and
  retries, but a suite that authenticates in every test will still spend its
  budget on setup; share one session where you can.

## Asserting on errors

Match on `kind` rather than on messages, which are KSeF's and may change:

```elixir
assert {:error, %KSeF.Error{kind: :rate_limited, retry_after: seconds}} = result
assert KSeF.Error.retryable?(error)
assert KSeF.Error.reauth_required?(error)
```
