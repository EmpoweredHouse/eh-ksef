defmodule Mix.Tasks.EhKsef.CheckEndpoints do
  @shortdoc "Compares implemented KSeF endpoints against the bundled OpenAPI spec"

  @moduledoc """
  Reports which KSeF API v2 endpoints this library implements, and which it does not.

      mix eh_ksef.check_endpoints
      mix eh_ksef.check_endpoints --missing

  The comparison is against `priv/openapi/ksef-v2.json`, the official description
  bundled with the library. Implemented endpoints are found by scanning `lib/` for the
  paths passed to `EhKsef.HTTP.Request` — crude, but it cannot drift from the code the
  way a hand-maintained list would.

  It exists so the coverage table in the README stays honest, and so a schema revision
  that adds endpoints is visible rather than silently unimplemented.

  ## Options

    * `--missing` — list only the endpoints that are not implemented.
    * `--json` — machine-readable output.
  """

  use Mix.Task

  @spec_path "priv/openapi/ksef-v2.json"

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
      Mix.shell().info(Jason.encode!(%{covered: covered, missing: missing}))
    else
      report(covered, missing, opts)
    end

    :ok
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

  @spec spec_paths() :: [String.t()]
  defp spec_paths do
    case File.read(@spec_path) do
      {:ok, contents} ->
        contents |> Jason.decode!() |> Map.fetch!("paths") |> Map.keys()

      {:error, reason} ->
        Mix.raise("could not read #{@spec_path}: #{:file.format_error(reason)}")
    end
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
