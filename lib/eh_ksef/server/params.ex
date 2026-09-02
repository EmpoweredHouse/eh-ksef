defmodule EhKsef.Server.Params do
  @moduledoc """
  Translates the headless service's JSON request bodies into library options.

  Kept separate from the router so the mapping is testable on its own, and so a
  bad request produces a clear `:validation` error rather than a `FunctionClauseError`
  from deep inside a route.

  Field names are this service's own — snake_case, matching the Elixir API rather
  than KSeF's camelCase. Enum *values* are accepted in either spelling, because a
  client that copied `"PermanentStorage"` out of the Ministry's documentation is
  not making a mistake.
  """

  @subject_types %{
    "subject1" => :subject1,
    "subject2" => :subject2,
    "subject3" => :subject3,
    "subject_authorized" => :subject_authorized,
    "Subject1" => :subject1,
    "Subject2" => :subject2,
    "Subject3" => :subject3,
    "SubjectAuthorized" => :subject_authorized
  }

  @subject_type_names ~w(subject1 subject2 subject3 subject_authorized)

  @date_types %{
    "issue" => :issue,
    "invoicing" => :invoicing,
    "permanent_storage" => :permanent_storage,
    "Issue" => :issue,
    "Invoicing" => :invoicing,
    "PermanentStorage" => :permanent_storage
  }

  @date_type_names ~w(issue invoicing permanent_storage)

  @doc """
  Every `subject_type` value this service accepts, in both spellings.

  `EhKsef.Server.OpenAPI.Schemas` publishes these as the enum in the request schema, so
  the documented contract cannot promise less than the service accepts. The snake_case
  form is this service's own; KSeF's spelling is accepted alongside it.

  ## Examples

      iex> "subject2" in EhKsef.Server.Params.subject_types()
      true

      iex> "Subject2" in EhKsef.Server.Params.subject_types()
      true
  """
  @spec subject_types() :: [String.t()]
  def subject_types, do: Map.keys(@subject_types)

  @doc """
  Every `date_range.date_type` value this service accepts, in both spellings.

  ## Examples

      iex> "permanent_storage" in EhKsef.Server.Params.date_types()
      true

      iex> "PermanentStorage" in EhKsef.Server.Params.date_types()
      true
  """
  @spec date_types() :: [String.t()]
  def date_types, do: Map.keys(@date_types)

  @doc """
  Builds `EhKsef.Invoices.Query` filters from a JSON body.

  Expects:

      {
        "subject_type": "subject2",
        "date_range": {"date_type": "permanent_storage", "from": "2026-08-01T00:00:00Z"}
      }

  ## Examples

      iex> body = %{
      ...>   "subject_type" => "subject2",
      ...>   "date_range" => %{"date_type" => "permanent_storage", "from" => "2026-08-01T00:00:00Z"}
      ...> }
      iex> {:ok, filters} = EhKsef.Server.Params.query_filters(body)
      iex> filters.options[:subject_type]
      :subject2

      iex> body = %{"subject_type" => "Subject2", "date_range" => %{"from" => "2026-08-01T00:00:00Z"}}
      iex> {:ok, filters} = EhKsef.Server.Params.query_filters(body)
      iex> filters.options[:subject_type]
      :subject2

      iex> {:error, error} = EhKsef.Server.Params.query_filters(%{})
      iex> error.kind
      :validation
  """
  @spec query_filters(map()) :: {:ok, EhKsef.Invoices.Query.t()} | {:error, EhKsef.Error.t()}
  def query_filters(%{} = body) do
    range = Map.get(body, "date_range") || %{}

    with {:ok, subject_type} <-
           fetch_enum(body, "subject_type", @subject_types, @subject_type_names),
         {:ok, from} <- fetch_datetime(range, "from"),
         {:ok, to} <- optional_datetime(range, "to"),
         {:ok, date_type} <-
           optional_enum(range, "date_type", @date_types, @date_type_names, :permanent_storage) do
      opts =
        [subject_type: subject_type, date_from: from, date_type: date_type]
        |> maybe_put(:date_to, to)
        |> maybe_put(:seller_nip, Map.get(body, "seller_nip"))
        |> maybe_put(:invoice_number, Map.get(body, "invoice_number"))
        |> maybe_put(:ksef_number, Map.get(body, "ksef_number"))
        |> maybe_put(:currency_codes, Map.get(body, "currency_codes"))

      case EhKsef.Invoices.Query.new_safe(opts) do
        {:ok, filters} -> {:ok, filters}
        {:error, error} -> {:error, EhKsef.Error.new(:validation, Exception.message(error))}
      end
    end
  end

  def query_filters(_body),
    do: {:error, EhKsef.Error.new(:validation, "expected a JSON object")}

  # `names` is the canonical spelling to suggest; `mapping` also accepts KSeF's.
  @spec fetch_enum(map(), String.t(), map(), [String.t()]) ::
          {:ok, atom()} | {:error, EhKsef.Error.t()}
  defp fetch_enum(body, key, mapping, names) do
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
               "#{key} must be one of #{inspect(names)}, got #{inspect(value)}"
             )}
        end
    end
  end

  @spec optional_enum(map(), String.t(), map(), [String.t()], atom()) ::
          {:ok, atom()} | {:error, EhKsef.Error.t()}
  defp optional_enum(body, key, mapping, names, default) do
    if Map.has_key?(body, key), do: fetch_enum(body, key, mapping, names), else: {:ok, default}
  end

  @spec fetch_datetime(map(), String.t()) :: {:ok, DateTime.t()} | {:error, EhKsef.Error.t()}
  defp fetch_datetime(body, key) do
    case Map.get(body, key) do
      nil ->
        {:error, EhKsef.Error.new(:validation, "date_range.#{key} is required")}

      value ->
        case EhKsef.Util.parse_datetime(value) do
          nil ->
            {:error,
             EhKsef.Error.new(:validation, "date_range.#{key} is not an ISO 8601 timestamp")}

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
