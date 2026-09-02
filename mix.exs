defmodule EhKsef.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/EmpoweredHouse/eh-ksef"

  def project do
    [
      app: :eh_ksef,
      version: @version,
      elixir: "~> 1.15",
      elixirc_paths: elixirc_paths(Mix.env()),
      elixirc_options: [warnings_as_errors: true],
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      aliases: aliases(),
      test_coverage: [
        summary: [threshold: 85],
        # `mix eh_ksef.server` is developer tooling that blocks forever by design.
        ignore_modules: [
          Mix.Tasks.EhKsef.Server,
          Mix.Tasks.EhKsef.CheckEndpoints,
          Mix.Tasks.EhKsef.Openapi,
          Mix.Tasks.EhKsef.Gen
        ]
      ],
      dialyzer: dialyzer(),
      name: "EhKsef",
      description: description(),
      package: package(),
      docs: docs(),
      source_url: @source_url
    ]
  end

  def application do
    [
      extra_applications: [:logger, :public_key, :crypto, :xmerl, :inets],
      mod: {EhKsef.Application, []}
    ]
  end

  def cli do
    # `precommit` ends in `mix test`, which refuses to run outside MIX_ENV=test.
    # Without it here the documented pre-push gate fails on its last step.
    [preferred_envs: ["test.integration": :test, coveralls: :test, precommit: :test]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  # The code generator is a development tool. It is not compiled into the released
  # library and `package.files` does not ship it.
  defp elixirc_paths(:dev), do: ["lib", "gen"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      # --- HTTP transport -------------------------------------------------
      {:req, "~> 0.5"},
      {:castore, "~> 1.0"},

      # --- Crypto / PKI ---------------------------------------------------
      # CSR (PKCS#10) generation, key generation, certificate + DN handling.
      {:x509, "~> 0.9"},
      # Exclusive XML canonicalization (C14N) for XAdES signatures.
      {:xmerl_c14n, "~> 0.2"},
      # Reading `accessToken` JWT claims (never for verification).
      # Capped below 1.11.11: from that release `jose_json_otp.erl` uses the `dynamic()`
      # type unconditionally, which does not exist before OTP 27, so jose stops
      # compiling on the OTP 25 and 26 this library still supports. Lift the cap when
      # the floor moves to OTP 27.
      {:jose, ">= 1.11.0 and < 1.11.11"},

      # --- Data handling --------------------------------------------------
      {:sweet_xml, "~> 0.7"},
      {:zstream, "~> 0.6"},
      {:decimal, "~> 2.0"},
      {:nimble_options, "~> 1.1"},
      {:telemetry, "~> 1.2"},
      {:jason, "~> 1.4", optional: true},

      # --- Optional: QR code rendering -------------------------------------
      # EhKsef.QR builds the verification links unaided; this only draws them.
      {:eqrcode, "~> 0.2", optional: true},

      # --- Optional: headless HTTP service --------------------------------
      {:plug, "~> 1.16", optional: true},
      {:bandit, "~> 1.5", optional: true},

      # --- Dev / test -----------------------------------------------------
      {:mox, "~> 1.2", only: :test},
      {:stream_data, "~> 1.1", only: [:dev, :test]},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp dialyzer do
    [
      plt_local_path: "priv/plts",
      plt_core_path: "priv/plts",
      plt_add_apps: [:mix, :ex_unit, :plug, :bandit],
      ignore_warnings: ".dialyzer_ignore.exs",
      flags: [:error_handling, :extra_return, :missing_return, :unmatched_returns]
    ]
  end

  defp description do
    "Client for the Polish National e-Invoicing System (KSeF) API v2 — " <>
      "authentication, certificate management, and fetching and sending invoices."
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md",
        "KSeF API docs" => "https://api.ksef.mf.gov.pl/docs/v2/index.html"
      },
      files:
        ~w(lib priv .formatter.exs mix.exs README.md CHANGELOG.md CONTRIBUTING.md LICENSE guides)
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      extras: [
        "README.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "LICENSE",
        "guides/authentication.md",
        "guides/certificates.md",
        "guides/fetching-invoices.md",
        "guides/sending-invoices.md",
        "guides/testing.md",
        "guides/server.md"
      ],
      groups_for_extras: [Guides: ~r"guides/"],
      # Every public module must match a group, or it lands unsorted at the bottom
      # of the sidebar. `mix eh_ksef.check_endpoints` does not catch that; review does.
      groups_for_modules: [
        Core: [
          EhKsef,
          EhKsef.Config,
          EhKsef.Error,
          EhKsef.Limits,
          EhKsef.OpenAPI,
          EhKsef.Types,
          EhKsef.Telemetry,
          EhKsef.Nip
        ],
        Authentication: ~r"^EhKsef\.(Auth|Session|Credential|Context|TokenStore)",
        Certificates: ~r"^EhKsef\.Certificates",
        Invoices: ~r"^EhKsef\.(Invoice|Invoices|FormCode|QR)",
        Sending: ~r"^EhKsef\.(Sending|UPO)",
        Tokens: ~r"^EhKsef\.Tokens",
        "Crypto & signing": ~r"^EhKsef\.(Crypto|Signer|KeyStore|X509)",
        Transport: ~r"^EhKsef\.(HTTP|RateLimiter)",
        "Headless server": ~r"^EhKsef\.Server"
      ]
    ]
  end

  defp aliases do
    [
      "test.integration": ["test --include integration"],
      precommit: [
        "compile --warnings-as-errors",
        "deps.unlock --check-unused",
        "format --check-formatted",
        "credo --strict",
        "test"
      ]
    ]
  end
end
