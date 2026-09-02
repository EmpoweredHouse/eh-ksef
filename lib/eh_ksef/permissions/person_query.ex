defmodule EhKsef.Permissions.PersonQuery do
  @moduledoc """
  Filters for `EhKsef.Permissions.query_person_grants/4`.

  `:query_type` is **required**, and it changes what the endpoint means:

    * `:in_current_context` — every permission effective in this context, however it
      got here.
    * `:granted_in_current_context` — only what this client granted to others. For an
      accounting bureau this is the staff list: who in the office can act, and for
      which clients.

  KSeF makes it mandatory and there is no sensible default, so it has to be passed.
  Omitting it fails locally rather than as an HTTP 400.

  ## Which identifier types each field accepts

  | Field | Accepts |
  | --- | --- |
  | `:author` | `:nip`, `:pesel`, `:fingerprint`, `:system` |
  | `:authorized` | `:nip`, `:pesel`, `:fingerprint` |
  | `:context` | `:nip`, `:internal_id` |
  | `:target` | `:nip`, `:internal_id`, `:all_partners` |

  `:scopes` excludes `:vat_ue_manage`, which a person permission cannot carry — see
  `EhKsef.Permissions.Scope.person_scopes/0`.

  ## Examples

      alias EhKsef.Permissions.{Identifier, PersonQuery}

      PersonQuery.new(query_type: :granted_in_current_context)

      PersonQuery.new(
        query_type: :in_current_context,
        authorized: Identifier.pesel("88102341294"),
        state: :active
      )
  """

  alias EhKsef.Permissions.{Identifier, Scope, State}

  @allowed_author [:nip, :pesel, :fingerprint, :system]
  @allowed_authorized [:nip, :pesel, :fingerprint]
  @allowed_context [:nip, :internal_id]
  @allowed_target [:nip, :internal_id, :all_partners]

  @query_types %{
    in_current_context: "PermissionsInCurrentContext",
    granted_in_current_context: "PermissionsGrantedInCurrentContext"
  }

  @schema [
    query_type: [
      type: {:in, [:in_current_context, :granted_in_current_context]},
      required: true,
      doc:
        "`:in_current_context` lists every permission effective here; " <>
          "`:granted_in_current_context` only what this client granted."
    ],
    author: [
      type: {:struct, Identifier},
      doc:
        "Who granted the permission. Accepts `:nip`, `:pesel`, `:fingerprint`, or " <>
          "`EhKsef.Permissions.Identifier.system/0` for permissions KSeF created itself."
    ],
    authorized: [
      type: {:struct, Identifier},
      doc: "Who holds the permission. Accepts `:nip`, `:pesel` or `:fingerprint`."
    ],
    context: [
      type: {:struct, Identifier},
      doc:
        "The permission's context, for grants made to subordinate-unit administrators. " <>
          "Accepts `:nip` or `:internal_id`."
    ],
    target: [
      type: {:struct, Identifier},
      doc:
        "For indirectly granted permissions, the entity they cover. Accepts `:nip`, " <>
          "`:internal_id`, or `EhKsef.Permissions.Identifier.all_partners/0` for general grants."
    ],
    scopes: [
      type: {:list, {:in, Scope.person_scopes()}},
      doc: "Only permissions conferring one of these. `:vat_ue_manage` is not accepted here."
    ],
    state: [
      type: {:in, [:active, :inactive]},
      doc: "Only permissions in this state. `:inactive` means dormant, not revoked."
    ]
  ]

  @typedoc "Validated filters for the person-permissions query."
  @type t :: %__MODULE__{options: keyword()}

  @enforce_keys [:options]
  defstruct [:options]

  @doc """
  Validates filters, raising on anything KSeF would reject.

  Accepts an already-built struct unchanged.

  ## Options

  #{NimbleOptions.docs(@schema)}

  ## Examples

      iex> filters = EhKsef.Permissions.PersonQuery.new(query_type: :in_current_context)
      iex> filters.options[:query_type]
      :in_current_context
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

      iex> {:error, error} = EhKsef.Permissions.PersonQuery.new_safe([])
      iex> error.key
      :query_type

      iex> {:error, error} =
      ...>   EhKsef.Permissions.PersonQuery.new_safe(
      ...>     query_type: :in_current_context,
      ...>     scopes: [:vat_ue_manage]
      ...>   )
      iex> error.key
      :scopes

      iex> alias EhKsef.Permissions.{Identifier, PersonQuery}
      iex> {:error, error} =
      ...>   PersonQuery.new_safe(
      ...>     query_type: :in_current_context,
      ...>     context: Identifier.pesel("88102341294")
      ...>   )
      iex> error.message
      "context accepts :nip, :internal_id, got :pesel"
  """
  @spec new_safe(t() | keyword()) ::
          {:ok, t()} | {:error, NimbleOptions.ValidationError.t() | EhKsef.Error.t()}
  def new_safe(%__MODULE__{} = filters), do: {:ok, filters}

  def new_safe(opts) when is_list(opts) do
    with {:ok, validated} <- NimbleOptions.validate(opts, @schema),
         :ok <- check_identifiers(validated) do
      {:ok, %__MODULE__{options: validated}}
    end
  end

  @doc """
  The option schema, for reuse and documentation.

  ## Examples

      iex> EhKsef.Permissions.PersonQuery.schema()[:query_type][:required]
      true
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema

  @doc """
  Renders the filters as the request body KSeF expects.

  ## Examples

      iex> alias EhKsef.Permissions.{Identifier, PersonQuery}
      iex> [query_type: :granted_in_current_context, target: Identifier.all_partners()]
      ...> |> PersonQuery.new()
      ...> |> PersonQuery.to_params()
      %{
        "queryType" => "PermissionsGrantedInCurrentContext",
        "targetIdentifier" => %{"type" => "AllPartners"}
      }
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{options: options}) do
    EhKsef.Util.compact(%{
      "queryType" => Map.fetch!(@query_types, Keyword.fetch!(options, :query_type)),
      "authorIdentifier" => optional(options[:author], &Identifier.to_params/1),
      "authorizedIdentifier" => optional(options[:authorized], &Identifier.to_params/1),
      "contextIdentifier" => optional(options[:context], &Identifier.to_params/1),
      "targetIdentifier" => optional(options[:target], &Identifier.to_params/1),
      "permissionTypes" => optional(options[:scopes], &Enum.map(&1, fn s -> Scope.param(s) end)),
      "permissionState" => optional(options[:state], &State.param/1)
    })
  end

  @spec check_identifiers(keyword()) :: :ok | {:error, EhKsef.Error.t()}
  defp check_identifiers(options) do
    [
      {options[:author], @allowed_author, :author},
      {options[:authorized], @allowed_authorized, :authorized},
      {options[:context], @allowed_context, :context},
      {options[:target], @allowed_target, :target}
    ]
    |> Enum.reduce_while(:ok, fn {identifier, allowed, field}, :ok ->
      case check(identifier, allowed, field) do
        :ok -> {:cont, :ok}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
  end

  @spec check(Identifier.t() | nil, [Identifier.type()], atom()) ::
          :ok | {:error, EhKsef.Error.t()}
  defp check(nil, _allowed, _field), do: :ok

  defp check(%Identifier{} = identifier, allowed, field),
    do: Identifier.validate(identifier, allowed, field)

  @spec optional(term(), (term() -> term())) :: term() | nil
  defp optional(nil, _fun), do: nil
  defp optional(value, fun), do: fun.(value)
end
