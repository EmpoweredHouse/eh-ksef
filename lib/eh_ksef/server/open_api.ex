defmodule EhKsef.Server.OpenAPI do
  @moduledoc """
  The OpenAPI description the headless service serves at `GET /openapi.json`.

  This describes *this service*, not KSeF — for KSeF's own contract see
  [the official documentation](https://api.ksef.mf.gov.pl/docs/v2/index.html), a copy
  of which is bundled at `priv/openapi/ksef-v2.json`.

  The document is assembled from `EhKsef.Server.OpenAPI.Registry`, which declares every
  operation once, and `EhKsef.Server.OpenAPI.Schemas`, which describes every body. That
  is what makes it worth generating a client from:

      openapi-generator generate -i http://localhost:4000/openapi.json -g typescript-fetch

  A test compares the registry against `EhKsef.Server.Router`'s routes in both
  directions, so the document can neither omit a route nor invent one.
  """

  alias EhKsef.Server.OpenAPI.{Registry, Schemas}

  # The statuses the router actually produces, from `send_problem/3`, `status_for/1`
  # and `authenticate/2`. Naming them individually beats `4XX`/`5XX`, which tells a
  # generator nothing it can turn into typed error handling.
  @error_responses %{
    validation: {400, "The request body or parameters are not valid"},
    unauthorized: {401, "The API key is missing or wrong, or KSeF rejected the session"},
    forbidden: {403, "The KSeF session lacks the permission this call needs"},
    not_found: {404, "No such route, or KSeF has no such resource"},
    rate_limited: {429, "KSeF's rate limit was reached"},
    misconfigured: {500, "The service is misconfigured and has no API key"},
    upstream: {502, "KSeF returned an error this service does not translate further"},
    session_unavailable: {503, "The service holds no usable KSeF session"},
    timeout: {504, "KSeF did not answer in time"}
  }

  @doc """
  Returns the OpenAPI 3.1 document as a map, ready to encode as JSON.

  ## Examples

      iex> spec = EhKsef.Server.OpenAPI.spec()
      iex> spec["openapi"]
      "3.1.0"
      iex> Map.has_key?(spec["paths"], "/v1/invoices/query")
      true

  Every body carries a schema, which is what a generator needs:

      iex> spec = EhKsef.Server.OpenAPI.spec()
      iex> get_in(spec, ["paths", "/v1/certificates/limits", "get", "responses", "200",
      ...>   "content", "application/json", "schema"])
      %{"$ref" => "#/components/schemas/CertificateLimits"}
  """
  @spec spec() :: map()
  def spec do
    %{
      "openapi" => "3.1.0",
      "info" => %{
        "title" => "KSeF headless service",
        "version" => EhKsef.version(),
        "description" =>
          "A JSON front end to the KSeF API v2, for systems not written in Elixir. " <>
            "Acts on behalf of the single taxpayer this instance is configured for."
      },
      "components" => %{
        "securitySchemes" => %{
          "bearer" => %{"type" => "http", "scheme" => "bearer"}
        },
        "schemas" => Schemas.all(),
        "responses" => error_responses()
      },
      "security" => [%{"bearer" => []}],
      "paths" => paths()
    }
  end

  @doc """
  Returns the paths this service documents, for cross-checking against the router.

  ## Examples

      iex> "/healthz" in EhKsef.Server.OpenAPI.documented_paths()
      true
  """
  @spec documented_paths() :: [String.t()]
  def documented_paths, do: Registry.operations() |> Enum.map(& &1.path) |> Enum.uniq()

  @doc """
  Returns the `Plug.Router` patterns this service documents.

  Compared against the router's own source by a test. This is the `:route` form, not
  the OpenAPI template, so the comparison needs no path rewriting to be meaningful.

  ## Examples

      iex> "/v1/invoices/:ksef_number" in EhKsef.Server.OpenAPI.documented_routes()
      true
  """
  @spec documented_routes() :: [String.t()]
  def documented_routes, do: Registry.operations() |> Enum.map(& &1.route) |> Enum.uniq()

  @doc """
  Returns the HTTP status one error kind is documented as producing.

  ## Examples

      iex> EhKsef.Server.OpenAPI.error_status(:session_unavailable)
      503
  """
  @spec error_status(atom()) :: pos_integer()
  def error_status(kind) do
    {status, _description} = Map.fetch!(@error_responses, kind)
    status
  end

  # --- Assembly --------------------------------------------------------------

  @spec paths() :: map()
  defp paths do
    Registry.operations()
    |> Enum.group_by(& &1.path)
    |> Map.new(fn {path, operations} ->
      {path, Map.new(operations, &{to_string(&1.method), operation(&1)})}
    end)
  end

  @spec operation(Registry.operation()) :: map()
  defp operation(declared) do
    %{
      "operationId" => declared.id,
      "summary" => declared.summary,
      "description" => declared.description,
      "responses" => responses(declared)
    }
    |> put_unless_empty("parameters", Enum.map(declared.parameters, &parameter/1))
    |> put_unless_nil("requestBody", request_body(declared.request_body))
    # An empty list overrides the document-level requirement, which is how OpenAPI
    # spells "this one is public".
    |> put_unless_nil("security", if(declared.public?, do: []))
  end

  @spec parameter(Registry.parameter()) :: map()
  defp parameter(declared) do
    %{
      "name" => declared.name,
      "in" => to_string(declared.in),
      "required" => declared.required?,
      "description" => declared.description,
      "schema" => declared.schema
    }
  end

  @spec request_body(Registry.request_body() | nil) :: map() | nil
  defp request_body(nil), do: nil

  defp request_body(declared) do
    %{
      "required" => declared.required?,
      "description" => declared.description,
      "content" => %{declared.media_type => content(declared)}
    }
  end

  @spec responses(Registry.operation()) :: map()
  defp responses(declared) do
    successes =
      Map.new(declared.responses, fn {status, response} ->
        {to_string(status),
         %{
           "description" => response.description,
           "content" => %{response.media_type => %{"schema" => schema(response.schema)}}
         }}
      end)

    Enum.reduce(declared.errors, successes, fn kind, acc ->
      {status, _description} = Map.fetch!(@error_responses, kind)
      Map.put(acc, to_string(status), %{"$ref" => "#/components/responses/#{kind}"})
    end)
  end

  @spec error_responses() :: map()
  defp error_responses do
    Map.new(@error_responses, fn {kind, {_status, description}} ->
      {to_string(kind),
       %{
         "description" => description,
         "content" => %{
           "application/problem+json" => %{
             "schema" => %{"$ref" => "#/components/schemas/Problem"}
           }
         }
       }}
    end)
  end

  @spec content(Registry.request_body()) :: map()
  defp content(declared) do
    %{"schema" => schema(declared.schema)}
    |> put_unless_nil("example", Map.get(declared, :example))
  end

  @spec schema(Registry.schema_ref()) :: map()
  defp schema({:ref, name}) do
    # Fails loudly at build time rather than serving a dangling `$ref`.
    _exists = Schemas.fetch!(name)
    %{"$ref" => "#/components/schemas/#{name}"}
  end

  defp schema(inline) when is_map(inline), do: inline

  @spec put_unless_nil(map(), String.t(), term()) :: map()
  defp put_unless_nil(map, _key, nil), do: map
  defp put_unless_nil(map, key, value), do: Map.put(map, key, value)

  @spec put_unless_empty(map(), String.t(), list()) :: map()
  defp put_unless_empty(map, _key, []), do: map
  defp put_unless_empty(map, key, value), do: Map.put(map, key, value)
end
