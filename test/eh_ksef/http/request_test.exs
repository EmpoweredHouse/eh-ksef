defmodule EhKsef.HTTP.RequestTest do
  use ExUnit.Case, async: true

  doctest EhKsef.HTTP.Request
  doctest EhKsef.HTTP.Response

  alias EhKsef.HTTP.Request

  describe "idempotency defaults" do
    test "GET is idempotent" do
      assert Request.get("/certificates/limits").idempotent?
    end

    test "POST, PUT and DELETE are not, because most of them consume state" do
      refute Request.post("/auth/challenge").idempotent?
      refute Request.put("/parts/1").idempotent?
      refute Request.delete("/auth/sessions/current").idempotent?
    end

    test "read-only POST query endpoints can opt back in" do
      assert Request.post("/invoices/query/metadata", idempotent?: true).idempotent?
    end
  end

  describe "access_token shorthand" do
    test "becomes a bearer auth tuple" do
      assert Request.get("/x", access_token: "jwt").auth == {:bearer, "jwt"}
    end

    test "an explicit :auth is left alone" do
      assert Request.get("/x", auth: {:bearer, "explicit"}).auth == {:bearer, "explicit"}
    end

    test "absent means unauthenticated" do
      assert Request.get("/x").auth == nil
    end
  end

  describe "url/2" do
    setup do: {:ok, config: EhKsef.Config.new(environment: :test)}

    test "builds a versioned URL from the path", %{config: config} do
      assert Request.url(Request.get("/auth/challenge"), config) ==
               "https://api-test.ksef.mf.gov.pl/v2/auth/challenge"
    end

    test "a raw_url wins, for the presigned URLs KSeF hands back", %{config: config} do
      request = Request.get("/ignored", raw_url: "https://storage.example/part/1?sig=abc")

      assert Request.url(request, config) == "https://storage.example/part/1?sig=abc"
    end
  end
end
