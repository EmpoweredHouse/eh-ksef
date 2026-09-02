defmodule EhKsef.Server.Params do
  @moduledoc """
  Translates the headless service's JSON request bodies into library options.

  Kept separate from the router so the mapping is testable on its own, and so a
  bad request produces a clear `:validation` error rather than a `FunctionClauseError`
  from deep inside a route.

  Keys are accepted in KSeF's own camelCase spelling, so a client that already
  speaks to KSeF needs no translation layer of its own.
  """

  @subject_types %{
    "Subject1" => :subject1,
    "Subject2" => :subject2,
    "Subject3" => :subject3,
    "SubjectAuthorized" => :subject_authorized
  }

  @date_types %{
    "Issue" => :issue,
    "Invoicing" => :invoicing,
    "PermanentStorage" => :permanent_storage
  }

  @doc """
  The `subjectType` values this service accepts, in KSeF's own spelling.

  `EhKsef.Server.OpenAPI.Schemas` publishes these as the enum in the request schema, so
  the documented contract and the accepted values cannot drift apart.

  ## Examples

      iex> "Subject2" in EhKsef.Server.Params.subject_types()
      true
  """
  @spec subject_types() :: [String.t()]
  def subject_types, do: Map.keys(@subject_types)

  @doc """
  The `dateRange.dateType` values this service accepts, in KSeF's own spelling.

  ## Examples

      iex> "PermanentStorage" in EhKsef.Server.Params.date_types()
      true
  """
  @spec date_types() :: [String.t()]
  def date_types, do: Map.keys(@date_types)

  @doc """
  Builds `EhKsef.Invoices.Query` filters from a JSON body.

  Expects KSeF's own shape:

      {
        "subjectType": "Subject2",
        "dateRange": {"dateType": "PermanentStorage", "from": "2026-08-01T00:00:00Z"}
      }

  ## Examples

      iex> body = %{
      ...>   "subjectType" => "Subject2",
      ...>   "dateRange" => %{"dateType" => "PermanentStorage", "from" => "2026-08-01T00:00:00Z"}
      ...> }
      iex> {:ok, filters} = EhKsef.Server.Params.query_filters(body)
      iex> filters.options[:subject_type]
      :subject2

      iex> {:error, error} = EhKsef.Server.Params.query_filters(%{})
      iex> error.kind
      :validation
  """
  @spec query_filters(map()) :: {:ok, EhKsef.Invoices.Query.t()} | {:error, EhKsef.Error.t()}
  def query_filters(%{} = body) do
    range = Map.get(body, "dateRange") || %{}

    with {:ok, subject_type} <- fetch_enum(body, "subjectType", @subject_types),
         {:ok, from} <- fetch_datetime(range, "from"),
         {:ok, to} <- optional_datetime(range, "to"),
         {:ok, date_type} <- optional_enum(range, "dateType", @date_types, :permanent_storage) do
      opts =
        [subject_type: subject_type, date_from: from, date_type: date_type]
        |> maybe_put(:date_to, to)
        |> maybe_put(:seller_nip, Map.get(body, "sellerNip"))
        |> maybe_put(:invoice_number, Map.get(body, "invoiceNumber"))
        |> maybe_put(:ksef_number, Map.get(body, "ksefNumber"))
        |> maybe_put(:currency_codes, Map.get(body, "currencyCodes"))

      case EhKsef.Invoices.Query.new_safe(opts) do
        {:ok, filters} -> {:ok, filters}
        {:error, error} -> {:error, EhKsef.Error.new(:validation, Exception.message(error))}
      end
    end
  end

  def query_filters(_body),
    do: {:error, EhKsef.Error.new(:validation, "expected a JSON object")}

  @spec fetch_enum(map(), String.t(), map()) :: {:ok, atom()} | {:error, EhKsef.Error.t()}
  defp fetch_enum(body, key, mapping) do
    case Map.get(body, key) do
      nil ->
        {:error, EhKsef.Error.new(:validation, "#{key} is required")}

      value ->
        case Map.fetch(mapping, value) do
          {:ok, atom} ->
            {:ok, atom}

          :error ->
            {:error,
             EhKsef.Error.new(
               :validation,
               "#{key} must be one of #{inspect(Map.keys(mapping))}, got #{inspect(value)}"
             )}
        end
    end
  end

  @spec optional_enum(map(), String.t(), map(), atom()) ::
          {:ok, atom()} | {:error, EhKsef.Error.t()}
  defp optional_enum(body, key, mapping, default) do
    if Map.has_key?(body, key), do: fetch_enum(body, key, mapping), else: {:ok, default}
  end

  @spec fetch_datetime(map(), String.t()) :: {:ok, DateTime.t()} | {:error, EhKsef.Error.t()}
  defp fetch_datetime(body, key) do
    case Map.get(body, key) do
      nil ->
        {:error, EhKsef.Error.new(:validation, "dateRange.#{key} is required")}

      value ->
        case EhKsef.Util.parse_datetime(value) do
          nil ->
            {:error,
             EhKsef.Error.new(:validation, "dateRange.#{key} is not an ISO 8601 timestamp")}

          datetime ->
            {:ok, datetime}
        end
    end
  end

  @spec optional_datetime(map(), String.t()) ::
          {:ok, DateTime.t() | nil} | {:error, EhKsef.Error.t()}
  defp optional_datetime(body, key) do
    if Map.has_key?(body, key), do: fetch_datetime(body, key), else: {:ok, nil}
  end

  @spec maybe_put(keyword(), atom(), term()) :: keyword()
  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, _key, []), do: opts
  defp maybe_put(opts, key, value), do: Keyword.put(opts, key, value)
end
