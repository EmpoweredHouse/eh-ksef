defmodule Mix.Tasks.EhKsef.Openapi do
  @shortdoc "Writes the headless service's OpenAPI description"

  @moduledoc """
  Renders `EhKsef.Server.OpenAPI.spec/0` as JSON.

      mix eh_ksef.openapi
      mix eh_ksef.openapi -o priv/openapi/eh-ksef-server.json
      mix eh_ksef.openapi --check

  The committed copy at `priv/openapi/eh-ksef-server.json` is what makes a contract
  change reviewable: it turns up in the pull request diff rather than only in a running
  service. `--check` regenerates and compares, so CI fails when the two drift.

  It also means a client can be generated without booting anything:

      openapi-generator generate -i priv/openapi/eh-ksef-server.json -g typescript-fetch

  ## Options

    * `-o`, `--output` — write to this path instead of standard output.
    * `--check` — exit non-zero if the file at `--output` is not what would be written.
  """

  use Mix.Task

  @default_output "priv/openapi/eh-ksef-server.json"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, _rest, _invalid} =
      OptionParser.parse(args, strict: [output: :string, check: :boolean], aliases: [o: :output])

    rendered = rendered_spec()

    cond do
      opts[:check] -> check(Keyword.get(opts, :output, @default_output), rendered)
      opts[:output] -> write(opts[:output], rendered)
      true -> Mix.shell().info(rendered)
    end
  end

  # A trailing newline so the file is a well-formed text file and `git diff` does not
  # complain about the last line.
  @spec rendered_spec() :: String.t()
  defp rendered_spec do
    EhKsef.Server.OpenAPI.spec()
    |> Jason.encode!(pretty: true)
    |> Kernel.<>("\n")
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
        Mix.raise("#{path} is out of date. Run `mix eh_ksef.openapi -o #{path}`.")

      {:error, reason} ->
        Mix.raise("could not read #{path}: #{:file.format_error(reason)}")
    end
  end
end
