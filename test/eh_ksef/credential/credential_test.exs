defmodule EhKsef.CredentialTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Credential.Certificate
  doctest EhKsef.Credential.KsefToken

  alias EhKsef.Auth.Challenge
  alias EhKsef.Credential
  alias EhKsef.KeyStore.Static

  @challenge %Challenge{
    challenge: "20260901-CR-461EA5B000-537A6BA15D-D7",
    timestamp: ~U[2026-09-01 10:00:00Z],
    timestamp_ms: 1_756_720_800_000
  }

  @accepted %{
    "referenceNumber" => "20260901-AU-ABC123",
    "authenticationToken" => %{
      "token" => "temporary-token",
      "validUntil" => "2026-09-01T10:10:00+00:00"
    }
  }

  describe "Certificate credential" do
    setup do
      key = X509.PrivateKey.new_ec(:secp256r1)
      certificate = X509.Certificate.self_signed(key, "/C=PL/O=Acme/CN=Jan Kowalski")

      credential =
        EhKsef.Credential.Certificate.new(
          nip: "5265877635",
          key: key,
          certificate: certificate
        )

      {:ok, credential: credential, certificate: certificate}
    end

    test "posts a signed XAdES document as XML", %{config: config, credential: credential} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/xades-signature"
        assert Conn.get_req_header(conn, "content-type") == ["application/xml"]

        {:ok, body, conn} = Conn.read_body(conn)

        assert body =~ ~s(<AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0">)
        assert body =~ "<Challenge>20260901-CR-461EA5B000-537A6BA15D-D7</Challenge>"
        assert body =~ "<Nip>5265877635</Nip>"
        assert body =~ "<SubjectIdentifierType>certificateSubject</SubjectIdentifierType>"
        assert body =~ "<ds:Signature"

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, operation} = Credential.authenticate(credential, @challenge, config)
      assert operation.reference_number == "20260901-AU-ABC123"
      assert operation.token == "temporary-token"
      assert operation.valid_until == ~U[2026-09-01 10:10:00Z]
    end

    test "the signature it sends actually verifies",
         %{config: config, credential: credential, certificate: certificate} do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:signed, body})

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, _operation} = Credential.authenticate(credential, @challenge, config)

      assert_received {:signed, signed}
      assert :ok = EhKsef.Signer.XmlDSig.verify(signed, certificate)
    end

    test "carries an authorization policy when given", %{config: config, credential: credential} do
      credential = %{
        credential
        | schema_version: :"2.1",
          authorization_policy: %{ip4_addresses: ["192.0.2.10"], ip4_masks: ["192.0.2.0/24"]}
      }

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)

        assert body =~ ~s(xmlns="http://ksef.mf.gov.pl/auth/token/2.1")
        assert body =~ "<Ip4Address>192.0.2.10</Ip4Address>"
        assert body =~ "<Ip4Mask>192.0.2.0/24</Ip4Mask>"

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, _operation} = Credential.authenticate(credential, @challenge, config)
    end

    test "reports the context it authenticates for", %{credential: credential} do
      assert Credential.context(credential) == EhKsef.Context.nip("5265877635")
    end

    test "surfaces a rejection from KSeF", %{config: config, credential: credential} do
      stub_json(
        %{
          "title" => "Bad Request",
          "detail" => "Nieprawidłowy podpis",
          "errors" => [%{"code" => 21_401, "description" => "Podpis nie przeszedł weryfikacji"}]
        },
        status: 400
      )

      assert {:error, %EhKsef.Error{kind: :api, code: 21_401}} =
               Credential.authenticate(credential, @challenge, config)
    end

    test "inspect redacts the private key", %{credential: credential} do
      inspected = inspect(credential)

      assert inspected =~ "redacted"
      refute inspected =~ "ECPrivateKey"
    end
  end

  describe "KsefToken credential" do
    setup do
      {certificate, private_key} = Static.self_signed(:ksef_token_encryption)
      :ok = Static.put_certificates([certificate])

      credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: "20260901-TK-SECRET")

      {:ok, credential: credential, certificate: certificate, private_key: private_key}
    end

    setup %{config: config} do
      {:ok, config: %{config | key_store: Static}}
    end

    test "seals token and challenge timestamp with the Ministry key",
         %{config: config, credential: credential, certificate: certificate, private_key: key} do
      test_pid = self()

      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/ksef-token"

        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, operation} = Credential.authenticate(credential, @challenge, config)
      assert operation.reference_number == "20260901-AU-ABC123"

      assert_received {:body, body}
      assert body["challenge"] == "20260901-CR-461EA5B000-537A6BA15D-D7"
      assert body["contextIdentifier"] == %{"type" => "Nip", "value" => "5265877635"}
      assert body["publicKeyId"] == certificate.public_key_id

      # The plaintext must be exactly "token|timestampMs" — the timestamp is the nonce.
      unwrapped =
        body["encryptedToken"]
        |> Base.decode64!()
        |> :public_key.decrypt_private(key,
          rsa_padding: :rsa_pkcs1_oaep_padding,
          rsa_oaep_md: :sha256,
          rsa_mgf1_md: :sha256
        )

      assert unwrapped == "20260901-TK-SECRET|1756720800000"
    end

    test "never sends the raw token", %{config: config, credential: credential} do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:raw, body})

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, _operation} = Credential.authenticate(credential, @challenge, config)

      assert_received {:raw, raw}
      refute raw =~ "20260901-TK-SECRET"
    end

    test "includes an authorization policy when given", %{config: config, credential: credential} do
      credential = %{credential | authorization_policy: %{ip4_ranges: ["192.0.2.1-192.0.2.255"]}}
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, _operation} = Credential.authenticate(credential, @challenge, config)

      assert_received {:body, body}

      assert body["authorizationPolicy"] == %{
               "allowedIps" => %{"ip4Ranges" => ["192.0.2.1-192.0.2.255"]}
             }
    end

    test "omits the policy entirely when there is none", %{config: config, credential: credential} do
      test_pid = self()

      stub_with(fn conn ->
        {:ok, body, conn} = Conn.read_body(conn)
        send(test_pid, {:body, Jason.decode!(body)})

        conn |> Conn.put_status(202) |> Req.Test.json(@accepted)
      end)

      assert {:ok, _operation} = Credential.authenticate(credential, @challenge, config)

      assert_received {:body, body}
      refute Map.has_key?(body, "authorizationPolicy")
    end

    test "fails clearly when the Ministry key is unavailable", %{
      config: config,
      credential: credential
    } do
      :ok = Static.put_certificates([])

      assert {:error, %EhKsef.Error{kind: :crypto}} =
               Credential.authenticate(credential, @challenge, config)
    end

    test "inspect redacts the token", %{credential: credential} do
      inspected = inspect(credential)

      assert inspected =~ "redacted"
      refute inspected =~ "20260901-TK-SECRET"
    end
  end
end
