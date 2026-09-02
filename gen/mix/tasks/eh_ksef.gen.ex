defmodule Mix.Tasks.EhKsef.Gen do
  @shortdoc "Regenerates the code derived from the bundled KSeF description"

  @moduledoc """
  Regenerates the source files derived from `priv/openapi/ksef-v2.json`.

      mix eh_ksef.gen
      mix eh_ksef.gen --check

  The output is **committed**, not built at compile time. That is deliberate: this is a
  tax API, and when KSeF renames a field you want it in a pull request diff rather than
  in behaviour that changes on the next rebuild. It also keeps `:jason` where it belongs
  — an optional dependency and a development tool — rather than making every consumer
  parse 600 KB of JSON on a clean build.

  `--check` regenerates in memory and compares, so CI fails when the committed files and
  the description disagree.

  ## Updating to a new KSeF revision

    1. Replace `priv/openapi/ksef-v2.json` by hand. Do not fetch it in CI: a silent
       upstream change should not become a silent behaviour change.
    2. Run `mix eh_ksef.gen`.
    3. Read the diff. Renamed fields, new enum members, changed rate limits and new
       endpoints all show up there.
    4. `mix eh_ksef.check_endpoints` reports anything newly added as not implemented.
  """

  use Mix.Task

  alias EhKsef.Gen.OpenAPIWriter

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, _rest, _invalid} = OptionParser.parse(args, strict: [check: :boolean])

    spec = EhKsef.Gen.Spec.load()

    [{OpenAPIWriter.output(), OpenAPIWriter.render(spec)}]
    |> Enum.each(fn {path, rendered} ->
      if opts[:check], do: check(path, rendered), else: write(path, rendered)
    end)
  end

  @spec write(String.t(), String.t()) :: :ok
  defp write(path, rendered) do
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, rendered)
    Mix.shell().info([:green, "wrote ", :reset, path])
  end

  @spec check(String.t(), String.t()) :: :ok
  defp check(path, rendered) do
    case File.read(path) do
      {:ok, ^rendered} ->
        Mix.shell().info([:green, "#{path} is up to date", :reset])

      {:ok, _stale} ->
        Mix.raise("#{path} is out of date. Run `mix eh_ksef.gen`.")

      {:error, reason} ->
        Mix.raise("could not read #{path}: #{:file.format_error(reason)}")
    end
  end
end
