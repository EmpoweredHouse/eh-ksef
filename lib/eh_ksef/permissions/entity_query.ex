defmodule EhKsef.Permissions.EntityQuery do
  @moduledoc """
  Filters for `EhKsef.Permissions.query_entity_grants/4`.

  One optional filter, `:context`, accepting `:nip` or `:internal_id`. An empty query
  returns every invoice permission granted to an organisation in the current context —
  which for a taxpayer is the list of accounting bureaux and other entities acting on
  its behalf.

  A separate module rather than a shared one so that a filter belonging to another
  permissions query fails here, naming the key, instead of being silently dropped on
  the way to KSeF.

  ## Examples

      alias EhKsef.Permissions.{EntityQuery, Identifier}

      EntityQuery.new([])
      EntityQuery.new(context: Identifier.nip("5265877635"))
  """

  alias EhKsef.Permissions.Identifier

  @allowed_context [:nip, :internal_id]

  @schema [
    context: [
      type: {:struct, Identifier},
      doc: "The taxpayer that granted the permission. Accepts `:nip` or `:internal_id`."
    ]
  ]

  @typedoc "Validated filters for the entity-permissions query."
  @type t :: %__MODULE__{options: keyword()}

  @enforce_keys [:options]
  defstruct [:options]

  @doc """
  Validates filters, raising on anything KSeF would reject.

  Accepts an already-built struct unchanged.

  ## Options

  #{NimbleOptions.docs(@schema)}

  ## Examples

      iex> alias EhKsef.Permissions.{EntityQuery, Identifier}
      iex> filters = EntityQuery.new(context: Identifier.nip("5265877635"))
      iex> filters.options[:context].value
      "5265877635"
  """
  @spec new(t() | keyword()) :: t()
  def new(%__MODULE__{} = filters), do: filters

  def new(opts) when is_list(opts) do
    case new_safe(opts) do
      {:ok, filters} -> filters
      {:error, exception} -> raise exception
    end
  end

  @doc """
  Validates filters, returning a tuple.

  ## Examples

      iex> {:ok, _filters} = EhKsef.Permissions.EntityQuery.new_safe([])
      iex> {:error, error} = EhKsef.Permissions.EntityQuery.new_safe(state: :active)
      iex> error.key
      [:state]

      iex> alias EhKsef.Permissions.{EntityQuery, Identifier}
      iex> {:error, error} = EntityQuery.new_safe(context: Identifier.fingerprint("A1B2"))
      iex> error.message
      "context accepts :nip, :internal_id, got :fingerprint"
  """
  @spec new_safe(t() | keyword()) ::
          {:ok, t()} | {:error, NimbleOptions.ValidationError.t() | EhKsef.Error.t()}
  def new_safe(%__MODULE__{} = filters), do: {:ok, filters}

  def new_safe(opts) when is_list(opts) do
    with {:ok, validated} <- NimbleOptions.validate(opts, @schema),
         :ok <- check_context(validated[:context]) do
      {:ok, %__MODULE__{options: validated}}
    end
  end

  @doc """
  The option schema, for reuse and documentation.

  ## Examples

      iex> EhKsef.Permissions.EntityQuery.schema()[:context][:type]
      {:struct, EhKsef.Permissions.Identifier}
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema

  @doc """
  Renders the filters as the request body KSeF expects.

  ## Examples

      iex> alias EhKsef.Permissions.{EntityQuery, Identifier}
      iex> [context: Identifier.internal_id("5265877635-00001")]
      ...> |> EntityQuery.new()
      ...> |> EntityQuery.to_params()
      %{"contextIdentifier" => %{"type" => "InternalId", "value" => "5265877635-00001"}}

      iex> EhKsef.Permissions.EntityQuery.to_params(EhKsef.Permissions.EntityQuery.new([]))
      %{}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{options: options}) do
    case options[:context] do
      %Identifier{} = identifier -> %{"contextIdentifier" => Identifier.to_params(identifier)}
      nil -> %{}
    end
  end

  @spec check_context(Identifier.t() | nil) :: :ok | {:error, EhKsef.Error.t()}
  defp check_context(nil), do: :ok

  defp check_context(%Identifier{} = identifier),
    do: Identifier.validate(identifier, @allowed_context, :context)
end
