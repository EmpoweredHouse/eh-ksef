defmodule EhKsef.Permissions.PersonalQuery do
  @moduledoc """
  Filters for `EhKsef.Permissions.query_personal_grants/4`.

  Every filter is optional: an empty query returns every permission the authenticated
  subject holds, which is usually what an accounting bureau's client list wants.

  ## Which identifier types each field accepts

  KSeF accepts a different subset at each field and rejects the rest with an opaque
  code 21405 that names no parameter, so the subsets are checked here instead.

  | Field | Accepts |
  | --- | --- |
  | `:context` | `:nip`, `:internal_id` |
  | `:target` | `:nip`, `:internal_id`, `:all_partners` |

  `:target` filters permissions received *indirectly*.
  `EhKsef.Permissions.Identifier.all_partners/0` there matches general grants — the
  ones covering every client of the delegating entity — rather than grants naming one.

  ## Examples

      alias EhKsef.Permissions.{Identifier, PersonalQuery}

      PersonalQuery.new(state: :active)

      PersonalQuery.new(
        context: Identifier.nip("5265877635"),
        scopes: [:invoice_read, :invoice_write]
      )
  """

  alias EhKsef.Permissions.{Identifier, Scope, State}

  @allowed_context [:nip, :internal_id]
  @allowed_target [:nip, :internal_id, :all_partners]

  @schema [
    context: [
      type: {:struct, Identifier},
      doc: "The taxpayer that granted the permission. Accepts `:nip` or `:internal_id`."
    ],
    target: [
      type: {:struct, Identifier},
      doc:
        "For indirectly granted permissions, the entity they cover. Accepts `:nip`, " <>
          "`:internal_id`, or `EhKsef.Permissions.Identifier.all_partners/0` for general grants."
    ],
    scopes: [
      type: {:list, {:in, Scope.scopes()}},
      doc: "Only permissions conferring one of these. See `EhKsef.Permissions.Scope`."
    ],
    state: [
      type: {:in, [:active, :inactive]},
      doc:
        "Only permissions in this state. `:inactive` means dormant, not revoked — " <>
          "see `EhKsef.Permissions.State`."
    ]
  ]

  @typedoc "Validated filters for the personal-permissions query."
  @type t :: %__MODULE__{options: keyword()}

  @enforce_keys [:options]
  defstruct [:options]

  @doc """
  Validates filters, raising on anything KSeF would reject.

  Accepts an already-built struct unchanged, so
  `EhKsef.Permissions.query_personal_grants/4` can take either.

  ## Options

  #{NimbleOptions.docs(@schema)}

  ## Examples

      iex> filters = EhKsef.Permissions.PersonalQuery.new(state: :active)
      iex> filters.options[:state]
      :active

      iex> EhKsef.Permissions.PersonalQuery.new([]).options
      []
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

      iex> {:ok, _filters} = EhKsef.Permissions.PersonalQuery.new_safe(scopes: [:invoice_read])
      iex> {:error, error} = EhKsef.Permissions.PersonalQuery.new_safe(scopes: [:teleport])
      iex> error.key
      :scopes

      iex> alias EhKsef.Permissions.{Identifier, PersonalQuery}
      iex> {:error, error} = PersonalQuery.new_safe(context: Identifier.pesel("88102341294"))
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

      iex> EhKsef.Permissions.PersonalQuery.schema()[:state][:type]
      {:in, [:active, :inactive]}
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema

  @doc """
  Renders the filters as the request body KSeF expects.

  Absent filters are omitted rather than sent as null.

  ## Examples

      iex> alias EhKsef.Permissions.{Identifier, PersonalQuery}
      iex> [context: Identifier.nip("5265877635"), state: :active]
      ...> |> PersonalQuery.new()
      ...> |> PersonalQuery.to_params()
      %{
        "contextIdentifier" => %{"type" => "Nip", "value" => "5265877635"},
        "permissionState" => "Active"
      }

      iex> EhKsef.Permissions.PersonalQuery.to_params(EhKsef.Permissions.PersonalQuery.new([]))
      %{}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{options: options}) do
    EhKsef.Util.compact(%{
      "contextIdentifier" => optional(options[:context], &Identifier.to_params/1),
      "targetIdentifier" => optional(options[:target], &Identifier.to_params/1),
      "permissionTypes" => optional(options[:scopes], &Enum.map(&1, fn s -> Scope.param(s) end)),
      "permissionState" => optional(options[:state], &State.param/1)
    })
  end

  @spec check_identifiers(keyword()) :: :ok | {:error, EhKsef.Error.t()}
  defp check_identifiers(options) do
    with :ok <- check(options[:context], @allowed_context, :context) do
      check(options[:target], @allowed_target, :target)
    end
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
