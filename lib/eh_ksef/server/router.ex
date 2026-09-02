if Code.ensure_loaded?(Plug.Router) do
  defmodule EhKsef.Server.Router do
    @moduledoc """
    HTTP routes for the headless service.

    Every route delegates to the library and translates the result to JSON; there is
    no logic here that is not also reachable from Elixir. Errors are rendered as
    RFC 7807 Problem Details, the same format KSeF itself uses, so a client already
    handling KSeF's errors handles these too.

    ## Routes

    | Method | Path | Library function | KSeF endpoint |
    | --- | --- | --- | --- |
    | `GET` | `/healthz` | — | — |
    | `GET` | `/openapi.json` | — | — |
    | `GET` | `/docs` | — | — |
    | `GET` | `/docs/redoc.standalone.js` | — | — |
    | `GET` | `/v1/status` | `EhKsef.Session.Server.session/1` | — |
    | `POST` | `/v1/invoices/query` | `EhKsef.Invoices.query_metadata/4` | `POST /invoices/query/metadata` |
    | `GET` | `/v1/invoices/:ksef_number` | `EhKsef.Invoices.get/3` | `GET /invoices/ksef/{ksefNumber}` |
    | `POST` | `/v1/invoices` | `EhKsef.Sending.*` | `POST /sessions/online*` |
    | `POST` | `/v1/invoices/exports` | `EhKsef.Invoices.export/4` | `POST /invoices/exports` |
    | `GET` | `/v1/invoices/exports/:reference` | `EhKsef.Invoices.export_status/3` | `GET /invoices/exports/{ref}` |
    | `GET` | `/v1/certificates` | `EhKsef.Certificates.query/3` | `POST /certificates/query` |
    | `GET` | `/v1/certificates/limits` | `EhKsef.Certificates.limits/2` | `GET /certificates/limits` |

    `/healthz`, `/openapi.json` and the `/docs` pair are unauthenticated, so a load
    balancer can probe the service, a client can generate stubs, and a browser — which
    cannot send a bearer header when following a link — can read the reference. `/docs`
    additionally requires `config :eh_ksef, EhKsef.Server, docs: true`.

    Everything else requires `Authorization: Bearer <api_key>`, and
    `EhKsef.Server.Endpoint` refuses to start without one.
    """

    use Plug.Router
    # `Plug.Parsers` raises on malformed JSON, and the default rendering is not
    # problem+json — which the description says every 4xx is.
    use Plug.ErrorHandler

    plug :match
    plug :authenticate

    plug Plug.Parsers,
      parsers: [:json],
      json_decoder: Jason,
      pass: ["*/*"],
      body_reader: {__MODULE__, :read_body, []}

    # After :authenticate, so an unauthenticated bad request is a 401 rather than a
    # 400 that tells an anonymous caller what the body should have looked like.
    plug EhKsef.Server.Validate

    plug :dispatch

    # Plug.Router hands a function plug the options given on its own `plug` line,
    # not the router's — so the configuration has to be put on the connection
    # before the pipeline runs. This is the documented way to do that.
    @impl Plug
    def call(conn, opts) do
      conn
      |> Plug.Conn.assign(:ksef_config, Keyword.get(opts, :config))
      |> Plug.Conn.assign(:api_key, Keyword.get(opts, :api_key))
      |> Plug.Conn.fetch_query_params()
      |> super(opts)
    end

    defoverridable call: 2

    @doc """
    Reads the request body, keeping the raw bytes so an invoice can be posted as XML.

    `Plug.Parsers` consumes the body, and an invoice arrives as `application/xml`
    rather than JSON, so the raw bytes are stashed before parsing.
    """
    @spec read_body(Plug.Conn.t(), keyword()) ::
            {:ok, binary(), Plug.Conn.t()}
            | {:more, binary(), Plug.Conn.t()}
            | {:error, term()}
    def read_body(conn, opts) do
      case Plug.Conn.read_body(conn, opts) do
        {:ok, body, conn} -> {:ok, body, Plug.Conn.assign(conn, :raw_body, body)}
        other -> other
      end
    end

    # --- Routes -------------------------------------------------------------

    get "/healthz" do
      send_json(conn, 200, %{status: "ok", version: EhKsef.version()})
    end

    get "/openapi.json" do
      send_json(conn, 200, EhKsef.Server.OpenAPI.spec())
    end

    get "/docs" do
      if EhKsef.Server.Docs.enabled?() do
        EhKsef.Server.Docs.render(conn)
      else
        send_problem(conn, docs_disabled(), 404)
      end
    end

    get "/docs/redoc.standalone.js" do
      if EhKsef.Server.Docs.enabled?() do
        EhKsef.Server.Docs.render_asset(conn)
      else
        send_problem(conn, docs_disabled(), 404)
      end
    end

    get "/v1/status" do
      with_session(conn, fn _config, session ->
        {:ok,
         %{
           context: session.context,
           access_token_valid_until: session.access_token_valid_until,
           reference_number: session.reference_number
         }}
      end)
    end

    post "/v1/invoices/query" do
      with_session(conn, fn config, session ->
        with {:ok, filters} <- EhKsef.Server.Params.query_filters(conn.body_params),
             {:ok, page} <-
               EhKsef.Invoices.query_metadata(config, session, filters,
                 page_offset: integer_param(conn.body_params, "page_offset", 0),
                 page_size: integer_param(conn.body_params, "page_size", 100)
               ) do
          {:ok,
           %{
             invoices: page.invoices,
             has_more: page.has_more?,
             truncated: page.truncated?,
             permanent_storage_hwm_date: page.permanent_storage_hwm_date
           }}
        end
      end)
    end

    get "/v1/invoices/exports/:reference" do
      with_session(conn, fn config, session ->
        EhKsef.Invoices.export_status(config, session, reference)
      end)
    end

    post "/v1/invoices/exports" do
      with_session(conn, fn config, session ->
        with {:ok, filters} <- EhKsef.Server.Params.query_filters(conn.body_params),
             {:ok, export} <- EhKsef.Invoices.export(config, session, filters) do
          # The caller needs the key to decrypt the package, and KSeF does not
          # store it. Returning it is the whole point of the endpoint.
          {:ok,
           %{
             reference_number: export.reference_number,
             encryption: export.encryption
           }}
        end
      end)
    end

    get "/v1/invoices/:ksef_number" do
      with_session(conn, fn config, session ->
        with {:ok, xml} <- EhKsef.Invoices.get(config, session, ksef_number) do
          {:xml, xml}
        end
      end)
    end

    post "/v1/invoices" do
      # An invoice arrives as application/xml, which `Plug.Parsers` passes through
      # without reading, so the body is read here.
      {conn, body} = raw_body(conn)

      with_session(conn, fn config, session ->
        EhKsef.Server.Send.run(config, session, body, conn.query_params)
      end)
    end

    get "/v1/certificates" do
      with_session(conn, fn config, session ->
        with {:ok, certificates, has_more?} <- EhKsef.Certificates.query(config, session) do
          {:ok,
           %{
             certificates: Enum.map(certificates, &certificate_json/1),
             has_more: has_more?
           }}
        end
      end)
    end

    get "/v1/certificates/limits" do
      with_session(conn, fn config, session ->
        EhKsef.Certificates.limits(config, session)
      end)
    end

    match _ do
      send_problem(conn, EhKsef.Error.new(:not_found, "no such route"), 404)
    end

    @impl Plug.ErrorHandler
    @spec handle_errors(Plug.Conn.t(), map()) :: Plug.Conn.t()
    def handle_errors(conn, %{reason: reason}) do
      kind = if conn.status in 400..499, do: :validation, else: :server_error

      send_problem(conn, EhKsef.Error.new(kind, message(reason)), conn.status || 500)
    end

    @spec message(term()) :: String.t()
    defp message(%{__exception__: true} = exception), do: Exception.message(exception)
    defp message(_other), do: "the request could not be processed"

    # --- Plugs --------------------------------------------------------------

    # `/healthz` so a load balancer can probe it, and `/openapi.json` because the
    # service's own contract is not a secret and clients need it to generate stubs.
    # `/docs` and its renderer join them: a browser navigating to a page cannot send a
    # bearer header, and the page is static HTML over a document that is already public.
    @public_paths ["/healthz", "/openapi.json", "/docs", "/docs/redoc.standalone.js"]

    @doc false
    @spec authenticate(Plug.Conn.t(), keyword()) :: Plug.Conn.t()
    def authenticate(%Plug.Conn{request_path: path} = conn, _opts) when path in @public_paths,
      do: conn

    def authenticate(conn, _opts) do
      case {conn.assigns[:api_key], bearer_token(conn)} do
        # The service holds a live KSeF session; a deployment that forgot the key
        # must not silently serve every route unauthenticated. `EhKsef.Server.Endpoint`
        # refuses to start without one, so this is the last line of defence.
        {nil, _presented} ->
          conn
          |> send_problem(
            EhKsef.Error.new(:server_error, "the service is misconfigured: no API key is set"),
            500
          )
          |> halt()

        {expected, presented} when is_binary(presented) ->
          # Constant time, so a wrong key cannot be discovered a byte at a time.
          if Plug.Crypto.secure_compare(expected, presented) do
            conn
          else
            conn
            |> send_problem(EhKsef.Error.new(:unauthorized, "invalid API key"), 401)
            |> halt()
          end

        _missing ->
          conn
          |> send_problem(EhKsef.Error.new(:unauthorized, "an API key is required"), 401)
          |> halt()
      end
    end

    # --- Helpers ------------------------------------------------------------

    @spec docs_disabled() :: EhKsef.Error.t()
    defp docs_disabled do
      EhKsef.Error.new(
        :not_found,
        "the API reference is not enabled; set `config :eh_ksef, EhKsef.Server, docs: true`"
      )
    end

    # `Plug.Parsers` stashes the body it read; anything it passed through is still
    # on the connection and has to be read now.
    @spec raw_body(Plug.Conn.t()) :: {Plug.Conn.t(), binary()}
    defp raw_body(conn) do
      case conn.assigns[:raw_body] do
        body when is_binary(body) and body != "" ->
          {conn, body}

        _unread ->
          case Plug.Conn.read_body(conn) do
            {:ok, body, conn} -> {conn, body}
            {:more, body, conn} -> {conn, body}
            {:error, _reason} -> {conn, ""}
          end
      end
    end

    @spec with_session(Plug.Conn.t(), (EhKsef.Config.t(), EhKsef.Session.t() -> term())) ::
            Plug.Conn.t()
    defp with_session(conn, fun) do
      config = conn.assigns[:ksef_config]

      case EhKsef.Session.Server.session(EhKsef.Server.Endpoint.session_key()) do
        {:ok, session} -> respond(conn, fun.(config, session))
        {:error, error} -> send_problem(conn, error, 503)
      end
    end

    @spec respond(Plug.Conn.t(), term()) :: Plug.Conn.t()
    defp respond(conn, {:ok, payload}), do: send_json(conn, 200, payload)

    defp respond(conn, {:xml, xml}) do
      conn
      |> Plug.Conn.put_resp_content_type("application/xml")
      |> Plug.Conn.send_resp(200, xml)
    end

    defp respond(conn, {:error, %EhKsef.Error{} = error}),
      do: send_problem(conn, error, status_for(error))

    @spec send_json(Plug.Conn.t(), pos_integer(), term()) :: Plug.Conn.t()
    defp send_json(conn, status, payload) do
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(status, Jason.encode!(EhKsef.Server.JSON.normalize(payload)))
    end

    # Errors are rendered as RFC 7807, the format KSeF itself uses, so a client
    # already handling KSeF's errors needs no second code path.
    @spec send_problem(Plug.Conn.t(), EhKsef.Error.t(), pos_integer()) :: Plug.Conn.t()
    defp send_problem(conn, %EhKsef.Error{} = error, status) do
      conn
      |> Plug.Conn.put_resp_content_type("application/problem+json")
      |> Plug.Conn.send_resp(
        status,
        Jason.encode!(%{
          title: to_string(error.kind),
          status: status,
          detail: error.message,
          code: error.code,
          trace_id: error.trace_id,
          errors: Enum.map(error.details, &Map.take(&1, [:code, :description]))
        })
      )
    end

    @spec status_for(EhKsef.Error.t()) :: pos_integer()
    defp status_for(%EhKsef.Error{status: status}) when is_integer(status), do: status

    defp status_for(%EhKsef.Error{kind: kind}) do
      case kind do
        :validation -> 400
        :unauthorized -> 401
        :forbidden -> 403
        :not_found -> 404
        :rate_limited -> 429
        :timeout -> 504
        _other -> 502
      end
    end

    @spec bearer_token(Plug.Conn.t()) :: String.t() | nil
    defp bearer_token(conn) do
      case Plug.Conn.get_req_header(conn, "authorization") do
        ["Bearer " <> token | _rest] -> token
        _absent -> nil
      end
    end

    @spec integer_param(map(), String.t(), integer()) :: integer()
    defp integer_param(params, key, default) do
      case Map.get(params, key) do
        value when is_integer(value) ->
          value

        value when is_binary(value) ->
          case Integer.parse(value) do
            {integer, ""} -> integer
            _invalid -> default
          end

        _absent ->
          default
      end
    end

    # The DER bytes are the certificate itself, not metadata about it; `/v1/certificates`
    # is a listing, and `EhKsef.Certificates.retrieve/3` is how you fetch the material.
    @spec certificate_json(EhKsef.Certificates.Certificate.t()) :: map()
    defp certificate_json(certificate) do
      certificate
      |> Map.from_struct()
      |> Map.drop([:der])
    end
  end
end
