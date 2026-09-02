defmodule EhKsef.Case do
  @moduledoc """
  Test case for exercising the library against a stubbed transport.

  Provides a `config` pointing at the `:test` environment whose HTTP calls are
  routed into `Req.Test` rather than the network, plus helpers for stubbing
  responses. Nothing here touches KSeF; see the `:integration` tag for tests that do.

      use EhKsef.Case, async: true

      test "fetches a challenge", %{config: config} do
        stub_json(%{"challenge" => "20260901-CR-ABC", "timestampMs" => 1_756_704_000_000})
        assert {:ok, challenge} = EhKsef.Auth.challenge(config)
        assert challenge.challenge == "20260901-CR-ABC"
      end
  """

  use ExUnit.CaseTemplate

  using do
    quote do
      import EhKsef.Case

      alias EhKsef.{Config, Error}
      alias EhKsef.HTTP.{Request, Response}
      alias Plug.Conn
    end
  end

  setup tags do
    # Req.Test ownership is per-process; in async tests each test owns its own stubs.
    if tags[:async],
      do: Req.Test.set_req_test_to_private(),
      else: Req.Test.set_req_test_to_shared()

    config =
      EhKsef.Config.new(
        environment: :test,
        http_options: [plug: {Req.Test, EhKsef}],
        # Keep retry backoff out of the test clock.
        retry_delay: 1,
        max_retries: 0
      )

    {:ok, config: config}
  end

  @doc """
  Stubs the next request with a JSON body and an optional status.

  ## Examples

      stub_json(%{"referenceNumber" => "ABC"}, status: 202)
  """
  @spec stub_json(term(), keyword()) :: :ok
  def stub_json(body, opts \\ []) do
    status = Keyword.get(opts, :status, 200)

    Req.Test.stub(EhKsef, fn conn ->
      conn
      |> Plug.Conn.put_status(status)
      |> Req.Test.json(body)
    end)
  end

  @doc """
  Stubs the next request with a raw body and content type — for invoice XML,
  UPO XML, and encrypted package parts.

  ## Examples

      stub_raw("<Faktura/>", content_type: "application/xml")
  """
  @spec stub_raw(binary(), keyword()) :: :ok
  def stub_raw(body, opts \\ []) do
    status = Keyword.get(opts, :status, 200)
    content_type = Keyword.get(opts, :content_type, "application/octet-stream")

    Req.Test.stub(EhKsef, fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type(content_type)
      |> Plug.Conn.send_resp(status, body)
    end)
  end

  @doc """
  Stubs a request with an arbitrary plug function, for asserting on what was sent.

  ## Examples

      stub_with(fn conn ->
        assert conn.request_path == "/v2/auth/challenge"
        Req.Test.json(conn, %{})
      end)
  """
  @spec stub_with((Plug.Conn.t() -> Plug.Conn.t())) :: :ok
  def stub_with(fun) when is_function(fun, 1), do: Req.Test.stub(EhKsef, fun)
end
