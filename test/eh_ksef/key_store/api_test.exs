defmodule EhKsef.KeyStore.APITest do
  # Not async: the ETS cache is shared process-wide, and these tests populate it.
  use EhKsef.Case, async: false

  alias EhKsef.KeyStore.{API, Static}

  setup %{config: config} do
    :ok = API.refresh(config)
    {:ok, config: %{config | key_store: API}}
  end

  defp entry(certificate, usage, opts \\ []) do
    %{
      "certificate" => Base.encode64(certificate.certificate_der),
      "certificateId" => certificate.certificate_id,
      "publicKeyId" => certificate.public_key_id,
      "validFrom" => Keyword.get(opts, :valid_from, "2025-01-01T00:00:00+00:00"),
      "validTo" => Keyword.get(opts, :valid_to, "2099-01-01T00:00:00+00:00"),
      "usage" => List.wrap(usage)
    }
  end

  describe "fetch/2" do
    test "retrieves and decodes the published certificates", %{config: config} do
      symmetric = Static.self_signed!(:symmetric_key_encryption)
      token = Static.self_signed!(:ksef_token_encryption)

      stub_with(fn conn ->
        assert conn.request_path == "/v2/security/public-key-certificates"
        assert conn.method == "GET"
        # This endpoint is public; sending a bearer token would be a mistake.
        assert Conn.get_req_header(conn, "authorization") == []

        Req.Test.json(conn, [
          entry(symmetric, "SymmetricKeyEncryption"),
          entry(token, "KsefTokenEncryption")
        ])
      end)

      assert {:ok, found} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      assert found.public_key_id == symmetric.public_key_id
      assert found.usages == [:symmetric_key_encryption]
    end

    test "selects by usage rather than returning the first entry", %{config: config} do
      symmetric = Static.self_signed!(:symmetric_key_encryption)
      token = Static.self_signed!(:ksef_token_encryption)

      stub_json([entry(symmetric, "SymmetricKeyEncryption"), entry(token, "KsefTokenEncryption")])

      assert {:ok, found} = EhKsef.KeyStore.fetch(config, :ksef_token_encryption)
      assert found.public_key_id == token.public_key_id
    end

    test "caches every certificate for a usage, not just those with identical lists",
         %{config: config} do
      # Overlapping usage lists share a cache key. Grouping by the whole list wrote
      # both groups to that key and the last write won, dropping a valid certificate.
      shared = Static.self_signed!(:symmetric_key_encryption)
      both = Static.self_signed!(:symmetric_key_encryption)

      stub_json([
        entry(shared, "SymmetricKeyEncryption", valid_to: "2099-01-01T00:00:00+00:00"),
        entry(both, ["SymmetricKeyEncryption", "KsefTokenEncryption"],
          valid_to: "2098-01-01T00:00:00+00:00"
        )
      ])

      # The one valid furthest into the future, which is the documented rule.
      assert {:ok, fresh} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      assert fresh.public_key_id == shared.public_key_id

      # And again from the cache, which must hold both certificates for the usage.
      assert {:ok, cached} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      assert cached.public_key_id == shared.public_key_id

      # The cache still answers for the usage only the other certificate carries.
      assert {:ok, token} = EhKsef.KeyStore.fetch(config, :ksef_token_encryption)
      assert token.public_key_id == both.public_key_id
    end

    test "caches, so a second fetch makes no request", %{config: config} do
      symmetric = Static.self_signed!(:symmetric_key_encryption)
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Req.Test.json(conn, [entry(symmetric, "SymmetricKeyEncryption")])
      end)

      assert {:ok, _first} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      assert {:ok, _second} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)

      assert :counters.get(count, 1) == 1
    end

    test "refresh/1 forces the next fetch back to the network", %{config: config} do
      symmetric = Static.self_signed!(:symmetric_key_encryption)
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Req.Test.json(conn, [entry(symmetric, "SymmetricKeyEncryption")])
      end)

      assert {:ok, _first} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      :ok = EhKsef.KeyStore.refresh(config)
      assert {:ok, _second} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)

      assert :counters.get(count, 1) == 2
    end

    test "prefers the key valid furthest into the future during a rotation",
         %{config: config} do
      outgoing = Static.self_signed!(:symmetric_key_encryption)
      incoming = Static.self_signed!(:symmetric_key_encryption)

      stub_json([
        entry(outgoing, "SymmetricKeyEncryption", valid_to: "2027-01-01T00:00:00+00:00"),
        entry(incoming, "SymmetricKeyEncryption", valid_to: "2029-01-01T00:00:00+00:00")
      ])

      assert {:ok, found} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      assert found.public_key_id == incoming.public_key_id
    end

    test "ignores certificates outside their validity window", %{config: config} do
      expired = Static.self_signed!(:symmetric_key_encryption)

      stub_json([
        entry(expired, "SymmetricKeyEncryption",
          valid_from: "2020-01-01T00:00:00+00:00",
          valid_to: "2021-01-01T00:00:00+00:00"
        )
      ])

      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)

      assert message =~ "no currently valid certificate"
    end

    test "reports when no certificate matches the usage", %{config: config} do
      token = Static.self_signed!(:ksef_token_encryption)
      stub_json([entry(token, "KsefTokenEncryption")])

      assert {:error, %EhKsef.Error{kind: :crypto}} =
               EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
    end

    test "surfaces an API failure as a KSeF error", %{config: config} do
      stub_json(%{"title" => "Service Unavailable"}, status: 503)

      assert {:error, %EhKsef.Error{kind: :server_error, status: 503}} =
               EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
    end

    test "rejects a response that is not a list", %{config: config} do
      stub_json(%{"certificates" => []})

      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)

      assert message =~ "expected a list"
    end

    test "fails the whole fetch if any entry is malformed", %{config: config} do
      symmetric = Static.self_signed!(:symmetric_key_encryption)

      stub_json([entry(symmetric, "SymmetricKeyEncryption"), %{"certificate" => "!!!"}])

      assert {:error, %EhKsef.Error{kind: :crypto}} =
               EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
    end
  end

  describe "caches are keyed per environment" do
    test "a test-environment fetch does not satisfy a demo-environment one", %{config: config} do
      symmetric = Static.self_signed!(:symmetric_key_encryption)
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Req.Test.json(conn, [entry(symmetric, "SymmetricKeyEncryption")])
      end)

      demo = %{config | environment: :demo}
      on_exit(fn -> API.refresh(demo) end)

      assert {:ok, _test_env} = EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)
      assert {:ok, _demo_env} = EhKsef.KeyStore.fetch(demo, :symmetric_key_encryption)

      assert :counters.get(count, 1) == 2
    end
  end
end
