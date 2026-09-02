import Config

# Only the release configures itself from the environment. `mix test` and `mix
# ksef.server` in dev leave this file alone — the Mix task reads the same
# variables itself, and a library's own test run must not pick up a deployment's
# configuration.
if config_env() == :prod do
  environment =
    case System.get_env("KSEF_ENVIRONMENT", "test") do
      "prod" -> :prod
      "demo" -> :demo
      "test" -> :test
      other -> raise "KSEF_ENVIRONMENT must be test, demo or prod, got #{inspect(other)}"
    end

  integer = fn name, default ->
    case System.get_env(name) do
      nil ->
        default

      value ->
        case Integer.parse(value) do
          {integer, ""} -> integer
          _invalid -> raise "#{name} must be an integer, got #{inspect(value)}"
        end
    end
  end

  # Containers publish a port; binding to the loopback address inside one would
  # make the service unreachable. Outside a container the library still defaults
  # to 127.0.0.1.
  ip =
    "KSEF_SERVER_IP"
    |> System.get_env("0.0.0.0")
    |> String.to_charlist()
    |> :inet.parse_address()
    |> case do
      {:ok, address} -> address
      {:error, :einval} -> raise "KSEF_SERVER_IP is not an IP address"
    end

  read_pem = fn name ->
    case System.get_env(name) do
      nil -> nil
      path -> File.read!(path)
    end
  end

  options =
    [
      enabled: true,
      ip: ip,
      port: integer.("KSEF_SERVER_PORT", 4000),
      api_key: System.get_env("KSEF_SERVER_API_KEY"),
      # Unauthenticated and advertises every route, so it is opt-in.
      docs: System.get_env("KSEF_SERVER_DOCS") in ["1", "true", "yes"],
      environment: environment,
      nip: System.get_env("KSEF_NIP"),
      ksef_token: System.get_env("KSEF_TOKEN"),
      key_pem: read_pem.("KSEF_KEY_PEM"),
      certificate_pem: read_pem.("KSEF_CERT_PEM")
    ]
    |> Enum.reject(fn {_key, value} -> is_nil(value) end)

  # `EhKsef.Server.Endpoint` validates the rest and refuses to start on anything
  # missing or malformed, so the container fails at boot rather than on the first
  # request.
  config :eh_ksef, EhKsef.Server, options
end
