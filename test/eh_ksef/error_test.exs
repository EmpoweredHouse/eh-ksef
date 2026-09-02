defmodule EhKsef.ErrorTest do
  use ExUnit.Case, async: true

  doctest EhKsef.Error

  alias EhKsef.Error

  describe "from_response/3 with RFC 7807 Problem Details" do
    test "extracts detail, first error code, and trace id" do
      body = %{
        "title" => "Bad Request",
        "status" => 400,
        "detail" => "Nieprawidłowy challenge",
        "errors" => [
          %{"code" => 21_001, "description" => "Challenge wygasł", "details" => ["po 10 min"]},
          %{"code" => 21_002, "description" => "Drugi błąd"}
        ],
        "traceId" => "0HN7A"
      }

      error = Error.from_response(400, body, [])

      assert error.kind == :api
      assert error.status == 400
      assert error.code == 21_001
      assert error.message == "Nieprawidłowy challenge"
      assert error.trace_id == "0HN7A"
      assert length(error.details) == 2
      assert [%{description: "Challenge wygasł", details: ["po 10 min"]} | _] = error.details
    end

    test "falls back to title when detail is absent" do
      assert %Error{message: "Bad Request"} =
               Error.from_response(400, %{"title" => "Bad Request", "errors" => []}, [])
    end
  end

  describe "from_response/3 with the legacy exception envelope" do
    test "reads exceptionDetailList and the reference number" do
      body = %{
        "exception" => %{
          "referenceNumber" => "20260901-EX-ABC",
          "exceptionDetailList" => [
            %{"exceptionCode" => 21_177, "exceptionDescription" => "Brak uprawnień"}
          ]
        }
      }

      error = Error.from_response(400, body, [])

      assert error.code == 21_177
      assert error.message == "Brak uprawnień"
      assert error.reference_number == "20260901-EX-ABC"
    end
  end

  describe "from_response/3 status mapping" do
    test "maps status codes onto kinds" do
      for {status, kind} <- [
            {401, :unauthorized},
            {403, :forbidden},
            {404, :not_found},
            {410, :gone},
            {429, :rate_limited},
            {400, :api},
            {422, :api},
            {500, :server_error},
            {503, :server_error}
          ] do
        assert %Error{kind: ^kind} = Error.from_response(status, %{}, [])
      end
    end

    test "reads retry-after on 429 and defaults to 5 seconds" do
      assert %Error{retry_after: 30} = Error.from_response(429, %{}, [{"retry-after", "30"}])
      assert %Error{retry_after: 5} = Error.from_response(429, %{}, [])
      assert %Error{retry_after: 5} = Error.from_response(429, %{}, [{"retry-after", "soon"}])
    end

    test "does not set retry_after on non-429 responses" do
      assert %Error{retry_after: nil} = Error.from_response(500, %{}, [{"retry-after", "30"}])
    end
  end

  describe "from_response/3 with an HTML interstitial" do
    test "recognizes gov.pl HTML pages rather than mis-parsing them" do
      html = "<!DOCTYPE html><html><head><title>Error</title></head><body>Blocked</body></html>"

      error = Error.from_response(403, html, [])

      assert error.kind == :html_response
      assert error.status == 403
      assert error.message =~ "HTML page"
    end

    test "treats a non-HTML binary body as an ordinary API error" do
      assert %Error{kind: :api, message: "plain text failure"} =
               Error.from_response(400, "plain text failure", [])
    end
  end

  describe "from_status/2" do
    test "reads an in-body status object" do
      error = Error.from_status(%{"code" => 415, "description" => "Podpis nieprawidłowy"})

      assert error.kind == :api
      assert error.code == 415
      assert error.message == "Podpis nieprawidłowy"
    end

    test "normalizes string details into detail entries" do
      error =
        Error.from_status(%{"code" => 400, "description" => "Błąd", "details" => ["a", "b"]})

      assert [%{description: "a"}, %{description: "b"}] = error.details
    end
  end

  describe "from_transport/1" do
    test "distinguishes timeouts from other transport failures" do
      assert %Error{kind: :timeout} = Error.from_transport(:timeout)
      assert %Error{kind: :timeout} = Error.from_transport(%Req.TransportError{reason: :timeout})

      assert %Error{kind: :transport} =
               Error.from_transport(%Req.TransportError{reason: :econnrefused})
    end
  end

  describe "retryable?/1 and reauth_required?/1" do
    test "only transient failures are retryable" do
      for kind <- [:rate_limited, :timeout, :transport, :server_error, :html_response] do
        assert Error.retryable?(Error.new(kind, "x")), "#{kind} should be retryable"
      end

      for kind <- [:api, :unauthorized, :forbidden, :not_found, :validation, :crypto, :signing] do
        refute Error.retryable?(Error.new(kind, "x")), "#{kind} should not be retryable"
      end
    end

    test "authentication failures ask for a new session, not a retry" do
      assert Error.reauth_required?(Error.new(:unauthorized, "x"))
      assert Error.reauth_required?(Error.new(:forbidden, "x"))
      refute Error.reauth_required?(Error.new(:rate_limited, "x"))
    end
  end

  describe "Exception.message/1" do
    test "renders the parts that are present" do
      error = Error.new(:api, "Brak uprawnień", status: 403, code: 21_177, trace_id: "abc")

      assert Exception.message(error) == "[api] HTTP 403 code 21177 Brak uprawnień (traceId: abc)"
    end

    test "omits absent parts" do
      assert Exception.message(Error.new(:validation, "bad NIP")) == "[validation] bad NIP"
    end
  end
end
