defmodule Mix.Tasks.EhKsef.CheckEndpoints do
  @shortdoc "Compares implemented KSeF endpoints against the bundled OpenAPI spec"

  @moduledoc """
  Reports which KSeF API v2 endpoints this library implements, and which it does not.

      mix eh_ksef.check_endpoints
      mix eh_ksef.check_endpoints --missing

  The endpoint list comes from `EhKsef.OpenAPI`, which is generated from
  `priv/openapi/ksef-v2.json`. Implemented endpoints are found by scanning `lib/` for the
  paths passed to `EhKsef.HTTP.Request` — crude, but it cannot drift from the code the
  way a hand-maintained list would.

  Some files under `lib/` contain KSeF paths as *data* rather than as calls:
  `EhKsef.OpenAPI` is the endpoint table itself, and `EhKsef.Server.*` serves the
  headless service's own routes. Scanning them would report every endpoint as
  implemented, so they are skipped. `@excluded_paths` is the list, and it is the first
  thing to check if this task ever reports suspiciously complete coverage.

  It exists so the coverage table in the README stays honest, and so a schema revision
  that adds endpoints is visible rather than silently unimplemented.

  ## Options

    * `--missing` — list only the endpoints that are not implemented.
    * `--json` — machine-readable output.
  """

  use Mix.Task

  # Files that mention KSeF paths without calling them. See the moduledoc.
  @excluded_paths [
    "lib/eh_ksef/open_api.ex",
    "lib/eh_ksef/server/"
  ]

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, _rest, _invalid} =
      OptionParser.parse(args, strict: [missing: :boolean, json: :boolean])

    spec_paths = spec_paths()
    implemented = implemented_paths()

    covered = Enum.filter(spec_paths, &implemented?(&1, implemented))
    missing = spec_paths -- covered

    if opts[:json] do
      Mix.shell().info(json(%{"covered" => Enum.sort(covered), "missing" => Enum.sort(missing)}))
    else
      report(covered, missing, opts)
    end

    :ok
  end

  # A tiny encoder, so `--json` does not reintroduce a dependency on the optional
  # `:jason` for output this simple.
  @spec json(%{String.t() => [String.t()]}) :: String.t()
  defp json(payload) do
    body =
      Enum.map_join(payload, ",", fn {key, values} ->
        ~s("#{key}":[) <> Enum.map_join(values, ",", &~s("#{&1}")) <> "]"
      end)

    "{" <> body <> "}"
  end

  @spec report([String.t()], [String.t()], keyword()) :: :ok
  defp report(covered, missing, opts) do
    total = length(covered) + length(missing)

    unless opts[:missing] do
      Mix.shell().info([:green, "Implemented (#{length(covered)}/#{total}):", :reset])
      Enum.each(Enum.sort(covered), &Mix.shell().info("  #{&1}"))
      Mix.shell().info("")
    end

    Mix.shell().info([:yellow, "Not implemented (#{length(missing)}/#{total}):", :reset])
    Enum.each(Enum.sort(missing), &Mix.shell().info("  #{&1}"))

    :ok
  end

  # Taken from the generated table rather than by re-parsing 600 KB of JSON — which also
  # means this task no longer depends on `:jason`, an optional dependency.
  @spec spec_paths() :: [String.t()]
  defp spec_paths do
    EhKsef.OpenAPI.operations() |> Enum.map(& &1.path) |> Enum.uniq()
  end

  # Scans `lib/` for the request paths the library builds. It looks for any string
  # literal beginning with `/`, rather than only for direct `Request.get("/…")`
  # calls, because most call sites pipe the path in. Segments interpolated at
  # runtime become `\#{...}` and are matched against the spec's `{placeholder}`
  # segments. Paths the library serves rather than calls (the headless service's
  # own routes) simply match nothing in the spec.
  @spec implemented_paths() :: [[String.t()]]
  defp implemented_paths do
    Path.wildcard("lib/**/*.ex")
    |> Enum.reject(&String.starts_with?(&1, @excluded_paths))
    |> Enum.flat_map(fn file ->
      file
      |> File.read!()
      |> then(
        &Regex.scan(~r/"(\/[A-Za-z0-9_\-\/{}$.]*(?:\#\{[^}]*\}[A-Za-z0-9_\-\/{}$.]*)*)"/, &1)
      )
      |> Enum.map(fn [_all, path] -> segments(path) end)
    end)
    |> Enum.uniq()
  end

  @spec implemented?(String.t(), [[String.t()]]) :: boolean()
  defp implemented?(spec_path, implemented) do
    expected = segments(spec_path)

    Enum.any?(implemented, &match_segments?(&1, expected))
  end

  @spec segments(String.t()) :: [String.t()]
  defp segments(path) do
    path
    |> String.split("/", trim: true)
    |> Enum.map(fn
      "{" <> _rest -> :placeholder
      segment -> if String.contains?(segment, "\#{"), do: :placeholder, else: segment
    end)
  end

  @spec match_segments?([String.t()], [String.t()]) :: boolean()
  defp match_segments?(actual, expected) when length(actual) == length(expected) do
    Enum.zip(actual, expected)
    |> Enum.all?(fn
      {:placeholder, _expected} -> true
      {_actual, :placeholder} -> true
      {same, same} -> true
      {_actual, _expected} -> false
    end)
  end

  defp match_segments?(_actual, _expected), do: false
end
