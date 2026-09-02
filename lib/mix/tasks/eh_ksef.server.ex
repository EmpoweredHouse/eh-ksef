defmodule Mix.Tasks.EhKsef.Server do
  @shortdoc "Runs the KSeF headless HTTP service"

  @moduledoc """
  Runs the headless HTTP service in the foreground.

      mix eh_ksef.server

  Configuration comes from `config :eh_ksef, EhKsef.Server, ...` and, for convenience
  during development, from environment variables:

  | Variable | Meaning |
  | --- | --- |
  | `KSEF_ENVIRONMENT` | `test` (default), `demo` or `prod` |
  | `KSEF_NIP` | the taxpayer to act for |
  | `KSEF_TOKEN` | a KSeF token from the taxpayer portal |
  | `KSEF_KEY_PEM` / `KSEF_CERT_PEM` | paths to a key and certificate, instead of a token |
  | `KSEF_SERVER_API_KEY` | required by every route except `/healthz` |
  | `KSEF_SERVER_PORT` | defaults to `4000` |
  | `KSEF_SERVER_DOCS` | `true` serves the API reference at `/docs`; off by default |

  Environment variables are for development. In production, configure the
  application properly and start it as a release — see `guides/server.md`.

  The service binds to `127.0.0.1` unless told otherwise. It holds a live KSeF
  session and can issue invoices in the taxpayer's name, so exposing it directly
  to a network would be a mistake; put it behind something that terminates TLS and
  authenticates callers.
  """

  use Mix.Task

  @impl Mix.Task
  @spec run([String.t()]) :: no_return()
  def run(_args) do
    opts = options()

    unless opts[:api_key] do
      Mix.raise("KSEF_SERVER_API_KEY is not set; the service refuses to start without it")
    end

    Application.put_env(:eh_ksef, EhKsef.Server, opts)

    Mix.Task.run("app.start")

    config = Application.get_env(:eh_ksef, EhKsef.Server)

    Mix.shell().info([
      :green,
      "KSeF headless service listening on http://127.0.0.1:#{config[:port]} ",
      :reset,
      "(environment: #{config[:environment]}, NIP: #{config[:nip]})"
    ])

    Process.sleep(:infinity)
  end

  @spec options() :: keyword()
  defp options do
    [
      enabled: true,
      port: env_integer("KSEF_SERVER_PORT", 4000),
      api_key: System.get_env("KSEF_SERVER_API_KEY"),
      docs: env_boolean("KSEF_SERVER_DOCS", false),
      environment: environment(),
      nip: System.get_env("KSEF_NIP"),
      ksef_token: System.get_env("KSEF_TOKEN"),
      key_pem: read_file(System.get_env("KSEF_KEY_PEM")),
      certificate_pem: read_file(System.get_env("KSEF_CERT_PEM"))
    ]
    |> Enum.reject(fn {_key, value} -> is_nil(value) end)
  end

  @spec environment() :: EhKsef.Types.environment()
  defp environment do
    case System.get_env("KSEF_ENVIRONMENT", "test") do
      "prod" -> :prod
      "demo" -> :demo
      _test -> :test
    end
  end

  # `/docs` is unauthenticated and advertises every route, so it stays opt-in rather
  # than following the "development convenience" default of the variables around it.
  @spec env_boolean(String.t(), boolean()) :: boolean()
  defp env_boolean(name, default) do
    case System.get_env(name) do
      nil -> default
      value -> String.downcase(value) in ["1", "true", "yes"]
    end
  end

  @spec env_integer(String.t(), integer()) :: integer()
  defp env_integer(name, default) do
    case System.get_env(name) do
      nil -> default
      value -> String.to_integer(value)
    end
  end

  @spec read_file(String.t() | nil) :: String.t() | nil
  defp read_file(nil), do: nil
  defp read_file(path), do: File.read!(path)
end
