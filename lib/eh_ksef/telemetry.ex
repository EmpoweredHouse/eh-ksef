defmodule EhKsef.Telemetry do
  @moduledoc """
  Telemetry events emitted by this library.

  Everything is published through `:telemetry`, so attaching a handler is the
  supported way to add logging, metrics or tracing. The library itself never logs —
  a library that writes to your logs on its own terms is a nuisance — so if you want
  request logs, attach `attach_default_logger/1`.

  ## `[:eh_ksef, :request, :start | :stop | :exception]`

  A `:telemetry.span/3` around every HTTP call to KSeF, emitted by `EhKsef.HTTP.request/2`.

  Measurements are the standard span ones (`:system_time`, then `:duration` in
  native units). Metadata:

  | Key | Present | Description |
  | --- | --- | --- |
  | `:method` | always | `:get`, `:post`, `:put` or `:delete` |
  | `:path` | always | API path as documented, without the `/v2` prefix |
  | `:environment` | always | `:test`, `:demo` or `:prod` |
  | `:idempotent?` | always | whether the transport was allowed to retry |
  | `:result` | `:stop` | `:ok` or `:error` |
  | `:status` | `:stop` | HTTP status, or `nil` for a transport failure |
  | `:error_kind` | `:stop` when `result: :error` | the `t:EhKsef.Error.kind/0` |

  Note that `:stop` carries `result: :error` for failed requests — a 4xx is a normal
  outcome, not an exception. `:exception` only fires if the transport itself raises.

  ## Example

      :telemetry.attach(
        "ksef-slow-requests",
        [:eh_ksef, :request, :stop],
        fn _event, %{duration: duration}, metadata, _config ->
          ms = System.convert_time_unit(duration, :native, :millisecond)
          if ms > 2_000, do: Logger.warning("slow KSeF call: \#{metadata.path} took \#{ms}ms")
        end,
        nil
      )
  """

  require Logger

  @request_events [
    [:eh_ksef, :request, :start],
    [:eh_ksef, :request, :stop],
    [:eh_ksef, :request, :exception]
  ]

  @doc """
  Returns every event name this library emits.

  Useful for wiring up `Telemetry.Metrics` or asserting on coverage in tests.

  ## Examples

      iex> [:eh_ksef, :request, :stop] in EhKsef.Telemetry.events()
      true
  """
  @spec events() :: [[atom()]]
  def events, do: @request_events

  @doc """
  Attaches a simple `Logger` handler for request events.

  Successful requests log at `level` (default `:debug`); failures log at `:warning`.
  Call once at application start. Detach with `detach_default_logger/0`.

  ## Examples

      :ok = EhKsef.Telemetry.attach_default_logger(:info)
  """
  @spec attach_default_logger(Logger.level()) :: :ok | {:error, :already_exists}
  def attach_default_logger(level \\ :debug) do
    :telemetry.attach_many(
      "ksef-default-logger",
      [[:eh_ksef, :request, :stop], [:eh_ksef, :request, :exception]],
      &__MODULE__.handle_event/4,
      %{level: level}
    )
  end

  @doc """
  Removes the handler attached by `attach_default_logger/1`.
  """
  @spec detach_default_logger() :: :ok | {:error, :not_found}
  def detach_default_logger, do: :telemetry.detach("ksef-default-logger")

  @doc """
  Handler used by `attach_default_logger/1`. Not intended to be called directly.
  """
  @spec handle_event([atom()], map(), map(), map()) :: :ok
  def handle_event([:eh_ksef, :request, :stop], %{duration: duration}, metadata, config) do
    ms = System.convert_time_unit(duration, :native, :millisecond)
    method = metadata.method |> to_string() |> String.upcase()
    line = "KSeF #{method} #{metadata.path} -> #{metadata[:status] || "—"} (#{ms}ms)"

    case metadata[:result] do
      :error -> Logger.warning(line <> " #{inspect(metadata[:error_kind])}")
      _ok -> Logger.log(config.level, line)
    end
  end

  def handle_event([:eh_ksef, :request, :exception], _measurements, metadata, _config) do
    Logger.error("KSeF request raised on #{metadata.path}: #{inspect(metadata[:reason])}")
  end
end
