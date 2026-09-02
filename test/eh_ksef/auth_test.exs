defmodule EhKsef.AuthTest do
  use EhKsef.Case, async: true

  doctest EhKsef.Auth
  doctest EhKsef.Auth.Challenge
  doctest EhKsef.Auth.Operation
  doctest EhKsef.Auth.TokenRequest
  doctest EhKsef.Context
  doctest EhKsef.Session
  doctest EhKsef.Util

  alias EhKsef.Auth
  alias EhKsef.Auth.{Challenge, Operation}

  @challenge_body %{
    "challenge" => "20260901-CR-461EA5B000-537A6BA15D-D7",
    "timestamp" => "2026-09-01T10:00:00+00:00",
    "timestampMs" => 1_756_720_800_000,
    "clientIp" => "192.0.2.10"
  }

  defp operation do
    %Operation{reference_number: "20260901-AU-ABC123", token: "auth-token"}
  end

  describe "challenge/1" do
    test "fetches a challenge without authenticating", %{config: config} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/challenge"
        assert conn.method == "POST"
        assert Conn.get_req_header(conn, "authorization") == []

        Req.Test.json(conn, @challenge_body)
      end)

      assert {:ok, %Challenge{} = challenge} = Auth.challenge(config)
      assert challenge.challenge == "20260901-CR-461EA5B000-537A6BA15D-D7"
      assert challenge.timestamp_ms == 1_756_720_800_000
      assert challenge.timestamp == ~U[2026-09-01 10:00:00Z]
      assert challenge.client_ip == "192.0.2.10"
    end

    test "reports a malformed response", %{config: config} do
      stub_json(%{"timestamp" => "2026-09-01T10:00:00+00:00"})

      assert {:error, %EhKsef.Error{kind: :api, message: message}} = Auth.challenge(config)
      assert message =~ "missing"
    end

    test "surfaces an API error", %{config: config} do
      stub_json(%{"title" => "Too Many Requests"}, status: 429)

      assert {:error, %EhKsef.Error{kind: :rate_limited, retry_after: 5}} = Auth.challenge(config)
    end
  end

  describe "status/3" do
    test "reads the outcome from the body, not the HTTP status", %{config: config} do
      # KSeF answers 200 for a *failed* authentication; only status.code tells the truth.
      stub_json(%{"status" => %{"code" => 415, "description" => "Podpis nieprawidłowy"}})

      assert {:error, %EhKsef.Error{kind: :api, code: 415, message: "Podpis nieprawidłowy"}} =
               Auth.status(config, operation())
    end

    test "treats a code below 200 as still processing", %{config: config} do
      stub_json(%{"status" => %{"code" => 100, "description" => "W trakcie"}})

      assert {:ok, :pending} = Auth.status(config, operation())
    end

    test "treats 200-299 as complete", %{config: config} do
      stub_json(%{"status" => %{"code" => 200, "description" => "Uwierzytelnianie zakończone"}})

      assert {:ok, :completed} = Auth.status(config, operation())
    end

    test "authenticates with the operation's temporary token", %{config: config} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/20260901-AU-ABC123"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer auth-token"]

        Req.Test.json(conn, %{"status" => %{"code" => 200, "description" => "ok"}})
      end)

      assert {:ok, :completed} = Auth.status(config, operation())
    end

    test "accepts a bare reference number with an explicit token", %{config: config} do
      stub_json(%{"status" => %{"code" => 200, "description" => "ok"}})

      assert {:ok, :completed} = Auth.status(config, "20260901-AU-ABC123", token: "auth-token")
    end

    test "reports a missing token instead of raising KeyError", %{config: config} do
      assert {:error, %EhKsef.Error{kind: :validation, message: message}} =
               Auth.status(config, "20260901-AU-ABC123")

      assert message =~ ":token"
    end

    test "reports a body with no status code", %{config: config} do
      stub_json(%{"startDate" => "2026-09-01T10:00:00+00:00"})

      assert {:error, %EhKsef.Error{message: message}} = Auth.status(config, operation())
      assert message =~ "no status code"
    end
  end

  describe "await/3" do
    test "returns once the operation completes", %{config: config} do
      count = :counters.new(1, [])

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        code = if :counters.get(count, 1) < 3, do: 100, else: 200

        Req.Test.json(conn, %{"status" => %{"code" => code, "description" => "x"}})
      end)

      assert :ok = Auth.await(config, operation(), interval: 1, timeout: 1_000)
      assert :counters.get(count, 1) == 3
    end

    test "times out without claiming the operation failed", %{config: config} do
      stub_json(%{"status" => %{"code" => 100, "description" => "W trakcie"}})

      assert {:error, %EhKsef.Error{kind: :timeout, message: message} = error} =
               Auth.await(config, operation(), interval: 1, timeout: 20)

      # A timeout is not a rejection: the operation may still complete.
      assert message =~ "may yet complete"
      assert error.reference_number == "20260901-AU-ABC123"
    end

    test "stops immediately when KSeF rejects the attempt", %{config: config} do
      stub_json(%{"status" => %{"code" => 415, "description" => "Podpis nieprawidłowy"}})

      assert {:error, %EhKsef.Error{code: 415}} =
               Auth.await(config, operation(), interval: 1, timeout: 5_000)
    end
  end

  describe "redeem/3" do
    test "exchanges the operation for a token pair", %{config: config} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/token/redeem"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer auth-token"]

        Req.Test.json(conn, %{
          "accessToken" => %{"token" => "access", "validUntil" => "2026-09-01T11:00:00+00:00"},
          "refreshToken" => %{"token" => "refresh", "validUntil" => "2026-09-08T10:00:00+00:00"}
        })
      end)

      assert {:ok, session} =
               Auth.redeem(config, operation(), context: EhKsef.Context.nip("5265877635"))

      assert session.access_token == "access"
      assert session.refresh_token == "refresh"
      assert session.access_token_valid_until == ~U[2026-09-01 11:00:00Z]
      assert session.reference_number == "20260901-AU-ABC123"
      assert session.context.value == "5265877635"
    end

    test "is never retried, because the tokens can only be collected once",
         %{config: config} do
      count = :counters.new(1, [])
      config = %{config | max_retries: 3, retry_delay: 1}

      stub_with(fn conn ->
        :counters.add(count, 1, 1)
        Conn.send_resp(conn, 500, "boom")
      end)

      assert {:error, %EhKsef.Error{kind: :server_error}} = Auth.redeem(config, operation())
      assert :counters.get(count, 1) == 1
    end
  end

  describe "refresh/2" do
    setup do
      {:ok,
       session: %EhKsef.Session{
         access_token: "old-access",
         refresh_token: "the-refresh-token",
         refresh_token_valid_until: ~U[2026-09-08 10:00:00Z]
       }}
    end

    test "authenticates with the refresh token, not the access token",
         %{config: config, session: session} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/token/refresh"
        assert Conn.get_req_header(conn, "authorization") == ["Bearer the-refresh-token"]

        Req.Test.json(conn, %{
          "accessToken" => %{"token" => "new-access", "validUntil" => "2026-09-01T12:00:00+00:00"}
        })
      end)

      assert {:ok, refreshed} = Auth.refresh(config, session)
      assert refreshed.access_token == "new-access"
      assert refreshed.access_token_valid_until == ~U[2026-09-01 12:00:00Z]
      # The refresh token itself is unchanged.
      assert refreshed.refresh_token == "the-refresh-token"
    end

    test "a 401 means re-authenticate, not retry", %{config: config, session: session} do
      stub_json(%{"title" => "Unauthorized"}, status: 401)

      assert {:error, %EhKsef.Error{kind: :unauthorized} = error} = Auth.refresh(config, session)
      assert EhKsef.Error.reauth_required?(error)
      refute EhKsef.Error.retryable?(error)
    end

    test "refuses a session that has no refresh token", %{config: config} do
      assert {:error, %EhKsef.Error{kind: :validation}} =
               Auth.refresh(config, %EhKsef.Session{access_token: "a"})
    end
  end

  describe "session revocation" do
    setup do: {:ok, session: %EhKsef.Session{access_token: "access"}}

    test "revokes the current session", %{config: config, session: session} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/sessions/current"
        assert conn.method == "DELETE"

        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Auth.revoke_current_session(config, session)
    end

    test "revokes another session by reference number", %{config: config, session: session} do
      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/sessions/20260901-AU-OTHER"
        Conn.send_resp(conn, 204, "")
      end)

      assert :ok = Auth.revoke_session(config, session, "20260901-AU-OTHER")
    end

    test "surfaces a failure", %{config: config, session: session} do
      stub_json(%{"title" => "Not Found"}, status: 404)

      assert {:error, %EhKsef.Error{kind: :not_found}} =
               Auth.revoke_current_session(config, session)
    end
  end
end
