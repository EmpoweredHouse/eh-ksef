defmodule EhKsef.Session.ServerTest do
  # Not async: the server is registered globally and Req.Test stubs must be shared
  # with it, since the HTTP calls happen inside the server process.
  use EhKsef.Case, async: false

  alias EhKsef.Session.Server

  @challenge %{
    "challenge" => "20260901-CR-461EA5B000-537A6BA15D-D7",
    "timestamp" => "2026-09-01T10:00:00+00:00",
    "timestampMs" => 1_756_720_800_000
  }

  @accepted %{
    "referenceNumber" => "20260901-AU-ABC123",
    "authenticationToken" => %{
      "token" => "temporary",
      "validUntil" => "2026-09-01T10:10:00+00:00"
    }
  }

  setup %{config: config} do
    {certificate, _private_key} = EhKsef.KeyStore.Static.self_signed(:ksef_token_encryption)

    # put_certificates/1 is process-local by design; the server runs in its own
    # process, so configure the store through application env here.
    Application.put_env(:eh_ksef, EhKsef.KeyStore.Static, certificates: [certificate])
    on_exit(fn -> Application.delete_env(:eh_ksef, EhKsef.KeyStore.Static) end)

    credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: "tk")
    key = {:test, System.unique_integer([:positive])}

    on_exit(fn -> if pid = Server.whereis(key), do: Process.exit(pid, :kill) end)

    {:ok, config: %{config | key_store: EhKsef.KeyStore.Static}, credential: credential, key: key}
  end

  # Answers the whole authentication handshake, minting a token that expires in
  # `access_ttl` seconds. Counts how many times tokens were issued.
  defp stub_auth(access_ttl, counter) do
    stub_with(fn conn ->
      case conn.request_path do
        "/v2/auth/challenge" ->
          Req.Test.json(conn, @challenge)

        "/v2/auth/ksef-token" ->
          conn |> Conn.put_status(202) |> Req.Test.json(@accepted)

        "/v2/auth/" <> _reference when conn.method == "GET" ->
          Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "ok"}})

        "/v2/auth/token/redeem" ->
          n = :counters.add(counter, 1, 1) || :counters.get(counter, 1)
          _ = n

          Req.Test.json(conn, %{
            "accessToken" => %{
              "token" => "access-#{:counters.get(counter, 1)}",
              "validUntil" => expires_in(access_ttl)
            },
            "refreshToken" => %{
              "token" => "refresh-#{:counters.get(counter, 1)}",
              "validUntil" => expires_in(86_400)
            }
          })

        "/v2/auth/token/refresh" ->
          :counters.add(counter, 2, 1)

          Req.Test.json(conn, %{
            "accessToken" => %{
              "token" => "refreshed-#{:counters.get(counter, 2)}",
              "validUntil" => expires_in(3600)
            }
          })

        "/v2/auth/sessions/current" ->
          Conn.send_resp(conn, 204, "")
      end
    end)
  end

  defp expires_in(seconds) do
    DateTime.utc_now() |> DateTime.add(seconds, :second) |> DateTime.to_iso8601()
  end

  describe "start/1" do
    test "authenticates on start and serves the session", ctx do
      counter = :counters.new(2, [])
      stub_auth(3600, counter)

      assert {:ok, _pid} =
               Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, session} = Server.session(ctx.key)
      assert session.access_token == "access-1"
      assert :counters.get(counter, 1) == 1
    end

    test "does not re-authenticate on every call", ctx do
      counter = :counters.new(2, [])
      stub_auth(3600, counter)

      {:ok, _pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      for _call <- 1..5, do: assert({:ok, _session} = Server.session(ctx.key))

      assert :counters.get(counter, 1) == 1
    end

    test "adopts a session already in the token store instead of opening a second one",
         ctx do
      counter = :counters.new(2, [])
      stub_auth(3600, counter)

      stored = %EhKsef.Session{
        access_token: "stored-access",
        access_token_valid_until: DateTime.add(DateTime.utc_now(), 3600)
      }

      :ok = EhKsef.TokenStore.put(ctx.config, ctx.key, stored)

      {:ok, _pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, %{access_token: "stored-access"}} = Server.session(ctx.key)
      # KSeF limits concurrent sessions per context, so reusing matters.
      assert :counters.get(counter, 1) == 0
    end

    test "survives an authentication failure at startup and retries on demand", ctx do
      # A transient failure must not turn into a permanent outage for a
      # long-running service, so the process stays up with no session and the
      # next call tries again.
      attempts = :counters.new(1, [])

      stub_with(fn conn ->
        case conn.request_path do
          "/v2/auth/challenge" ->
            :counters.add(attempts, 1, 1)

            if :counters.get(attempts, 1) == 1 do
              conn |> Conn.put_status(503) |> Req.Test.json(%{"title" => "Service Unavailable"})
            else
              Req.Test.json(conn, @challenge)
            end

          "/v2/auth/ksef-token" ->
            conn |> Conn.put_status(202) |> Req.Test.json(@accepted)

          "/v2/auth/" <> _reference when conn.method == "GET" ->
            Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "ok"}})

          "/v2/auth/token/redeem" ->
            Req.Test.json(conn, %{
              "accessToken" => %{"token" => "access", "validUntil" => expires_in(3600)},
              "refreshToken" => %{"token" => "refresh", "validUntil" => expires_in(86_400)}
            })
        end
      end)

      assert {:ok, pid} =
               Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      # Startup failed, but the process is still alive...
      assert Process.alive?(pid)
      # ...and the first call retries and succeeds.
      assert {:ok, %{access_token: "access"}} = Server.session(ctx.key)
      assert :counters.get(attempts, 1) == 2
    end

    test "keeps returning the error while authentication keeps failing", ctx do
      stub_json(%{"title" => "Unauthorized", "detail" => "Bad token"}, status: 401)

      assert {:ok, pid} =
               Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:error, %EhKsef.Error{kind: :unauthorized}} = Server.session(ctx.key)
      assert {:error, %EhKsef.Error{kind: :unauthorized}} = Server.session(ctx.key)
      # Still alive: recovery is possible once the credential is fixed.
      assert Process.alive?(pid)
    end

    test "ensure_started/1 is idempotent", ctx do
      counter = :counters.new(2, [])
      stub_auth(3600, counter)

      assert {:ok, pid} =
               Server.ensure_started(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, ^pid} =
               Server.ensure_started(key: ctx.key, config: ctx.config, credential: ctx.credential)
    end
  end

  describe "token freshness" do
    test "refreshes rather than re-authenticating when the token is near expiry", ctx do
      counter = :counters.new(2, [])
      # Expires in 30s with a 120s margin, so the very first session/1 must refresh.
      stub_auth(30, counter)

      {:ok, _pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, session} = Server.session(ctx.key)
      assert session.access_token =~ "refreshed-"
      assert :counters.get(counter, 1) == 1, "should not have authenticated twice"
      assert :counters.get(counter, 2) == 1, "should have refreshed once"
    end

    test "re-authenticates when the refresh token is rejected", ctx do
      counter = :counters.new(2, [])

      stub_with(fn conn ->
        case conn.request_path do
          "/v2/auth/challenge" ->
            Req.Test.json(conn, @challenge)

          "/v2/auth/ksef-token" ->
            conn |> Conn.put_status(202) |> Req.Test.json(@accepted)

          "/v2/auth/" <> _ref when conn.method == "GET" ->
            Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "ok"}})

          "/v2/auth/token/redeem" ->
            :counters.add(counter, 1, 1)

            Req.Test.json(conn, %{
              "accessToken" => %{
                "token" => "access-#{:counters.get(counter, 1)}",
                "validUntil" => expires_in(if :counters.get(counter, 1) == 1, do: 30, else: 3600)
              },
              "refreshToken" => %{"token" => "refresh", "validUntil" => expires_in(86_400)}
            })

          # KSeF invalidates both tokens when a permission is withdrawn.
          "/v2/auth/token/refresh" ->
            conn |> Conn.put_status(401) |> Req.Test.json(%{"title" => "Unauthorized"})
        end
      end)

      {:ok, _pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, session} = Server.session(ctx.key)
      assert session.access_token == "access-2"
      assert :counters.get(counter, 1) == 2
    end
  end

  describe "close/1" do
    test "revokes the session with KSeF and stops the server", ctx do
      counter = :counters.new(2, [])
      revoked = :counters.new(1, [])

      stub_with(fn conn ->
        case conn.request_path do
          "/v2/auth/challenge" ->
            Req.Test.json(conn, @challenge)

          "/v2/auth/ksef-token" ->
            conn |> Conn.put_status(202) |> Req.Test.json(@accepted)

          "/v2/auth/" <> _r when conn.method == "GET" ->
            Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "ok"}})

          "/v2/auth/token/redeem" ->
            :counters.add(counter, 1, 1)

            Req.Test.json(conn, %{
              "accessToken" => %{"token" => "access", "validUntil" => expires_in(3600)},
              "refreshToken" => %{"token" => "refresh", "validUntil" => expires_in(86_400)}
            })

          "/v2/auth/sessions/current" ->
            :counters.add(revoked, 1, 1)
            Conn.send_resp(conn, 204, "")
        end
      end)

      {:ok, pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)
      ref = Process.monitor(pid)

      assert {:ok, _session} = Server.session(ctx.key)
      assert :ok = Server.close(ctx.key)
      assert_receive {:DOWN, ^ref, :process, ^pid, :normal}

      # Abandoning rather than revoking would consume the per-context session budget.
      assert :counters.get(revoked, 1) == 1
      assert EhKsef.TokenStore.fetch(ctx.config, ctx.key) == :error
    end

    test "closing an unknown key is a no-op", ctx do
      assert :ok = Server.close(ctx.key)
    end
  end

  describe "session/2 without a server" do
    test "reports that nothing is running", ctx do
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Server.session(ctx.key)

      assert message =~ "no session server"
    end
  end

  describe "fetch/2" do
    test "returns the config the session was authenticated against, with the session", ctx do
      counter = :counters.new(2, [])
      stub_auth(3600, counter)

      {:ok, _pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, config, session} = Server.fetch(ctx.key)

      # The pair is the point: taking the session from here and the config from
      # somewhere else is a mismatch nothing in the library would catch.
      assert config == ctx.config
      assert session.access_token == "access-1"
    end

    test "refreshes a stale token just as session/2 does", ctx do
      counter = :counters.new(2, [])
      # Expires in 30s against the default 120s margin, so this call must refresh.
      stub_auth(30, counter)

      {:ok, _pid} = Server.start(key: ctx.key, config: ctx.config, credential: ctx.credential)

      assert {:ok, config, session} = Server.fetch(ctx.key)

      assert session.access_token =~ "refreshed-"
      assert :counters.get(counter, 2) == 1, "should have refreshed once"
      # The config is still the server's, unaffected by the refresh.
      assert config == ctx.config
    end

    test "reports that nothing is running", ctx do
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Server.fetch(ctx.key)

      assert message =~ "no session server"
    end
  end
end
