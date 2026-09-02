defmodule EhKsef.Gen.Spec do
  @moduledoc false

  # Reads the bundled KSeF description into the shape the writers want: one entry per
  # operation, with the pieces that are worth extracting already pulled out of KSeF's
  # Polish prose.
  #
  # Development-only. See `Mix.Tasks.EhKsef.Gen`.

  @spec_path "priv/openapi/ksef-v2.json"
  @methods ~w(get post put delete patch)

  @type operation :: %{
          method: atom(),
          path: String.t(),
          tag: String.t(),
          summary: String.t(),
          docs_url: String.t(),
          rate_limit: map() | nil
        }

  @spec path() :: String.t()
  def path, do: @spec_path

  @doc false
  @spec load() :: map()
  def load do
    case File.read(@spec_path) do
      {:ok, contents} -> Jason.decode!(contents)
      {:error, reason} -> Mix.raise("could not read #{@spec_path}: #{:file.format_error(reason)}")
    end
  end

  @doc false
  @spec operations(map()) :: [operation()]
  def operations(spec) do
    for {path, methods} <- Map.fetch!(spec, "paths"),
        {method, operation} <- methods,
        method in @methods do
      tag = operation |> Map.get("tags", []) |> List.first() || "Inne"

      %{
        method: String.to_atom(method),
        path: path,
        tag: tag,
        summary: Map.get(operation, "summary", ""),
        docs_url: EhKsef.Gen.Docs.url(tag, path, method),
        rate_limit: EhKsef.Gen.Docs.rate_limit(operation)
      }
    end
    |> Enum.sort_by(&{&1.tag, &1.path, &1.method})
  end

  # KSeF's `info.version` is just "v2"; the real revision is in the title or the build
  # string, so record whatever identifies this copy rather than a value that never moves.
  @doc false
  @spec api_version(map()) :: String.t()
  def api_version(spec) do
    info = Map.fetch!(spec, "info")

    Map.get(info, "x-build") || Map.get(info, "version") || "unknown"
  end
end
