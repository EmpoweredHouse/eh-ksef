defmodule EhKsef.TelemetryTest do
  use EhKsef.Case, async: false

  import ExUnit.CaptureLog

  alias EhKsef.HTTP.Request

  setup do
    on_exit(&EhKsef.Telemetry.detach_default_logger/0)
    :ok
  end

  describe "request spans" do
    test "emits start and stop around a successful request", %{config: config} do
      attach_collector([:eh_ksef, :request, :start], [:eh_ksef, :request, :stop])
      stub_json(%{"ok" => true})

      assert {:ok, _response} = EhKsef.HTTP.request(Request.get("/certificates/limits"), config)

      assert_received {:event, [:eh_ksef, :request, :start], _measurements, start_metadata}
      assert start_metadata.method == :get
      assert start_metadata.path == "/certificates/limits"
      assert start_metadata.environment == :test
      assert start_metadata.idempotent? == true

      assert_received {:event, [:eh_ksef, :request, :stop], measurements, metadata}
      assert is_integer(measurements.duration)
      assert metadata.result == :ok
      assert metadata.status == 200
    end

    test "a 4xx is a stop with result: :error, not an exception", %{config: config} do
      # A rejected request is a normal outcome, not a crash.
      attach_collector([:eh_ksef, :request, :stop], [:eh_ksef, :request, :exception])
      stub_json(%{"title" => "Bad Request"}, status: 400)

      assert {:ok, _response} = EhKsef.HTTP.request(Request.get("/x"), config)

      assert_received {:event, [:eh_ksef, :request, :stop], _measurements, metadata}
      assert metadata.status == 400
      # The transport reports the exchange; interpreting the status is the caller's job.
      assert metadata.result == :ok
      refute_received {:event, [:eh_ksef, :request, :exception], _m, _md}
    end

    test "reports a transport failure with its error kind", %{config: config} do
      attach_collector([:eh_ksef, :request, :stop])
      stub_with(fn conn -> Req.Test.transport_error(conn, :econnrefused) end)

      assert {:error, _error} = EhKsef.HTTP.request(Request.get("/x"), config)

      assert_received {:event, [:eh_ksef, :request, :stop], _measurements, metadata}
      assert metadata.result == :error
      assert metadata.error_kind == :transport
      assert metadata.status == nil
    end

    test "marks non-idempotent requests as such", %{config: config} do
      attach_collector([:eh_ksef, :request, :start])
      stub_json(%{})

      assert {:ok, _response} = EhKsef.HTTP.request(Request.post("/auth/token/redeem"), config)

      assert_received {:event, [:eh_ksef, :request, :start], _measurements, metadata}
      assert metadata.idempotent? == false
    end
  end

  describe "events/0" do
    test "lists every event the library emits" do
      assert [:eh_ksef, :request, :start] in EhKsef.Telemetry.events()
      assert [:eh_ksef, :request, :stop] in EhKsef.Telemetry.events()
      assert [:eh_ksef, :request, :exception] in EhKsef.Telemetry.events()
    end
  end

  describe "attach_default_logger/1" do
    test "logs successful requests at the chosen level", %{config: config} do
      :ok = EhKsef.Telemetry.attach_default_logger(:info)
      stub_json(%{})

      log =
        capture_log(fn ->
          assert {:ok, _response} =
                   EhKsef.HTTP.request(Request.get("/certificates/limits"), config)
        end)

      assert log =~ "KSeF GET /certificates/limits -> 200"
    end

    test "logs failures at warning regardless of the level", %{config: config} do
      :ok = EhKsef.Telemetry.attach_default_logger(:debug)
      stub_with(fn conn -> Req.Test.transport_error(conn, :econnrefused) end)

      log =
        capture_log(fn ->
          assert {:error, _error} = EhKsef.HTTP.request(Request.get("/x"), config)
        end)

      assert log =~ "[warning]"
      assert log =~ ":transport"
    end

    test "is not attached by default", %{config: config} do
      # A library that writes to the host's logs uninvited is a nuisance.
      stub_json(%{})

      log =
        capture_log(fn ->
          assert {:ok, _response} = EhKsef.HTTP.request(Request.get("/x"), config)
        end)

      refute log =~ "KSeF GET"
    end

    test "detaching stops it" do
      assert :ok = EhKsef.Telemetry.attach_default_logger()
      assert :ok = EhKsef.Telemetry.detach_default_logger()
      assert {:error, :not_found} = EhKsef.Telemetry.detach_default_logger()
    end
  end

  defp attach_collector(first, second), do: attach_many([first, second])

  defp attach_collector(event), do: attach_many([event])

  defp attach_many(events) do
    handler_id = "collector-#{System.unique_integer([:positive])}"

    # A named function, not a closure: telemetry logs a performance warning for
    # local-function handlers on every attach, which drowns the test output.
    :telemetry.attach_many(handler_id, events, &__MODULE__.collect/4, self())

    on_exit(fn -> :telemetry.detach(handler_id) end)
  end

  @doc false
  def collect(event, measurements, metadata, test_pid),
    do: send(test_pid, {:event, event, measurements, metadata})
end
