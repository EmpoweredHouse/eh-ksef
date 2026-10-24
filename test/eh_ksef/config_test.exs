defmodule EhKsef.ConfigTest do
  use ExUnit.Case, async: true

  alias EhKsef.Config

  describe "new/1" do
    test "derives the base URL from the environment" do
      assert Config.new(environment: :test).base_url == "https://api-test.ksef.mf.gov.pl"
      assert Config.new(environment: :demo).base_url == "https://api-demo.ksef.mf.gov.pl"
      assert Config.new(environment: :prod).base_url == "https://api.ksef.mf.gov.pl"
    end

    test "an explicit base_url overrides the environment and loses its trailing slash" do
      config = Config.new(environment: :prod, base_url: "http://localhost:4000/")

      assert config.base_url == "http://localhost:4000"
      assert config.environment == :prod
    end

    test "defaults every swappable module to its production implementation" do
      config = Config.new(environment: :test)

      assert config.http == EhKsef.HTTP.Req
      assert config.signer == EhKsef.Signer.XmlDSig
      assert config.crypto == EhKsef.Crypto.Default
      assert config.key_store == EhKsef.KeyStore.API
      assert config.token_store == EhKsef.TokenStore.ETS
      assert config.rate_limiter == EhKsef.RateLimiter.None
    end

    test "requires an environment" do
      assert_raise NimbleOptions.ValidationError, ~r/required/, fn -> Config.new([]) end
    end

    test "rejects an unknown environment" do
      assert_raise NimbleOptions.ValidationError, fn -> Config.new(environment: :staging) end
    end

    test "rejects unknown options rather than silently ignoring them" do
      assert_raise NimbleOptions.ValidationError, fn ->
        Config.new(environment: :test, timout: 1_000)
      end
    end

    test "takes :req_steps as a list of one-argument functions, defaulting to none" do
      assert Config.new(environment: :test).req_steps == []

      step = &Req.Request.put_header(&1, "x-step", "1")
      assert Config.new(environment: :test, req_steps: [step]).req_steps == [step]

      # A Req plugin takes one argument; a two-argument function is a mistake
      # better caught here than as a crash on the first request.
      assert_raise NimbleOptions.ValidationError, ~r/req_steps/, fn ->
        Config.new(environment: :test, req_steps: [fn _req, _opts -> :ok end])
      end
    end
  end

  describe "new_safe/1" do
    test "returns a tuple instead of raising" do
      assert {:ok, %Config{environment: :demo}} = Config.new_safe(environment: :demo)
      assert {:error, %NimbleOptions.ValidationError{key: :environment}} = Config.new_safe([])
    end
  end

  describe "request_url/2" do
    test "inserts the /v2 API prefix" do
      config = Config.new(environment: :test)

      assert Config.request_url(config, "/auth/challenge") ==
               "https://api-test.ksef.mf.gov.pl/v2/auth/challenge"

      assert Config.request_url(config, "/invoices/ksef/123") ==
               "https://api-test.ksef.mf.gov.pl/v2/invoices/ksef/123"
    end
  end

  describe "production?/1" do
    test "only :prod counts as production" do
      assert Config.production?(Config.new(environment: :prod))
      refute Config.production?(Config.new(environment: :demo))
      refute Config.production?(Config.new(environment: :test))
    end
  end
end
