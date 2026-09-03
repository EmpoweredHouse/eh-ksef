if Code.ensure_loaded?(Plug.Router) do
  defmodule EhKsef.Server.Validate do
    @moduledoc """
    Rejects requests the served OpenAPI description says are not valid.

    It validates against `EhKsef.Server.OpenAPI.Registry` — the same declarations the
    document is rendered from — so the contract cannot promise one thing and the service
    accept another.

    ## What it does not do

    It is a *shape* gate, not a semantic one. `EhKsef.Server.Params` and
    `EhKsef.Invoices.Query.new_safe/1` stay authoritative: they hold the rules JSON
    Schema cannot express, such as the date range KSeF caps at roughly three months, and
    they are shared with callers using the library directly. Duplicating them here would
    make the HTTP path and the Elixir path disagree.

    So this catches `"subject_type": 5` and a missing `date_range.from`; `Params` still
    catches `"subject_type": "Everyone"`. Both render the same
    `EhKsef.Error.new(:validation, …)`, so a client sees one error format.

    ## The XML body is never read here

    `Plug.Parsers` is configured with `pass: ["*/*"]`, so it does not read an
    `application/xml` body — the bytes are still on the socket for the route to read.
    Reading them here would consume them and break `POST /v1/invoices` entirely. For an
    XML operation this checks the content type and nothing else.
    """

    @behaviour Plug

    alias EhKsef.Server.OpenAPI.{Registry, Schemas}

    @impl Plug
    @spec init(keyword()) :: keyword()
    def init(opts), do: opts

    @impl Plug
    @spec call(Plug.Conn.t(), keyword()) :: Plug.Conn.t()
    def call(conn, _opts) do
      # No matched route means the router's catch-all, which must still 404 at dispatch
      # rather than being turned into a 400 here.
      with {:ok, route} <- matched_route(conn),
           {:ok, operation} <- Registry.fetch(method(conn), route) do
        validate(conn, operation)
      else
        :error -> conn
      end
    end

    @spec validate(Plug.Conn.t(), Registry.operation()) :: Plug.Conn.t()
    defp validate(conn, operation) do
      case parameter_errors(conn, operation) ++ body_errors(conn, operation) do
        [] -> conn
        errors -> reject(conn, errors)
      end
    end

    # --- Parameters ------------------------------------------------------------

    @spec parameter_errors(Plug.Conn.t(), Registry.operation()) :: [String.t()]
    defp parameter_errors(conn, operation) do
      Enum.flat_map(operation.parameters, fn parameter ->
        # A path parameter is spelled the same in the document and in the route, because
        # both follow the service's snake_case rule. `EhKsef.Server.OpenAPITest` asserts
        # they keep agreeing — if they ever diverge, the lookup below would silently find
        # nothing and skip validation rather than fail.
        source = if parameter.in == :query, do: conn.query_params, else: conn.path_params

        case Map.fetch(source, parameter.name) do
          {:ok, value} -> parameter_error(value, parameter)
          :error -> missing_parameter_error(parameter)
        end
      end)
    end

    # Path parameters are validated for type and length only, never against a pattern.
    # `GET /v1/invoices/nonsense` reaches KSeF today and comes back 404; a regex here
    # would turn a missing invoice into a 400 and change what callers already rely on.
    @spec parameter_error(term(), Registry.parameter()) :: [String.t()]
    defp parameter_error(value, parameter) do
      case EhKsef.Server.Schema.validate(value, parameter.schema) do
        :ok -> []
        {:error, errors} -> Enum.map(errors, &String.replace_prefix(&1, "value", parameter.name))
      end
    end

    @spec missing_parameter_error(Registry.parameter()) :: [String.t()]
    defp missing_parameter_error(%{required?: true, name: name}), do: ["#{name} is required"]
    defp missing_parameter_error(_optional), do: []

    # --- Body --------------------------------------------------------------------

    @spec body_errors(Plug.Conn.t(), Registry.operation()) :: [String.t()]
    defp body_errors(_conn, %{request_body: nil}), do: []

    defp body_errors(conn, %{request_body: %{media_type: "application/json"} = body}) do
      case EhKsef.Server.Schema.validate(
             conn.body_params,
             resolve(body.schema),
             &Schemas.fetch!/1
           ) do
        :ok -> []
        {:error, errors} -> errors
      end
    end

    # See the moduledoc: reading an XML body here would consume it.
    defp body_errors(_conn, %{request_body: %{media_type: _other}}), do: []

    @spec resolve(Registry.schema_ref()) :: map()
    defp resolve({:ref, name}), do: Schemas.fetch!(name)
    defp resolve(inline) when is_map(inline), do: inline

    # --- Rejection ---------------------------------------------------------------

    # The same shape `EhKsef.Server.Params` produces, so a caller handles one format.
    @spec reject(Plug.Conn.t(), [String.t()]) :: Plug.Conn.t()
    defp reject(conn, [first | _rest] = errors) do
      details = Enum.map(errors, &%{code: nil, description: &1})

      conn
      |> Plug.Conn.put_resp_content_type("application/problem+json")
      |> Plug.Conn.send_resp(
        400,
        Jason.encode!(%{
          title: "validation",
          status: 400,
          detail: first,
          code: nil,
          trace_id: nil,
          errors: details
        })
      )
      |> Plug.Conn.halt()
    end

    # --- Route lookup --------------------------------------------------------------

    @spec matched_route(Plug.Conn.t()) :: {:ok, String.t()} | :error
    defp matched_route(conn) do
      case conn.private do
        %{plug_route: {route, _fun}} -> {:ok, route}
        _unmatched -> :error
      end
    end

    @methods %{
      "GET" => :get,
      "POST" => :post,
      "PUT" => :put,
      "PATCH" => :patch,
      "DELETE" => :delete,
      "HEAD" => :head,
      "OPTIONS" => :options
    }

    # `plug :match` sets `plug_route` for the router's catch-all too, so this runs for
    # any method at all. `String.to_existing_atom/1` raised on one whose atom happens
    # not to exist — `PROPFIND /healthz` became a 500 instead of the 404 the catch-all
    # would have sent. An unrecognised method cannot match a declared operation, so
    # `nil` is the honest answer and `Registry.fetch/2` returns `:error` for it.
    @spec method(Plug.Conn.t()) :: atom() | nil
    defp method(conn), do: Map.get(@methods, conn.method)
  end
end
