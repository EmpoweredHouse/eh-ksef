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

Tag such tests and exclude them by default, so a normal run needs no credentials:

```elixir
# test/test_helper.exs
ExUnit.start(exclude: [:integration])
```

```elixir
@moduletag :integration

test "authenticates against the TEST environment" do
  config = KSeF.Config.new(environment: :test)
  credential = KSeF.Credential.KsefToken.new(nip: System.fetch_env!("KSEF_NIP"),
                                             token: System.fetch_env!("KSEF_TOKEN"))

  assert {:ok, session} = KSeF.Auth.authenticate(config, credential)
  on_exit(fn -> KSeF.Auth.revoke_current_session(config, session) end)
end
```

```bash
mix test --include integration
```

Two cautions. TEST accepts self-signed certificates, so **its data is shared between
integrators** — use random NIPs and no real data. And it is maintained daily between
16:00 and 18:00 Polish time, when failures may not be yours.

## Asserting on errors

Match on `kind` rather than on messages, which are KSeF's and may change:

```elixir
assert {:error, %KSeF.Error{kind: :rate_limited, retry_after: seconds}} = result
assert KSeF.Error.retryable?(error)
assert KSeF.Error.reauth_required?(error)
```
