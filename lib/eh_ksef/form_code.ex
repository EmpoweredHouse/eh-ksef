defmodule EhKsef.FormCode do
  @moduledoc """
  Identifies the XSD schema a batch of invoices is validated against.

  Declared when opening a sending session; KSeF validates every invoice in that
  session against the schema named here, and rejects the session outright if the
  code does not exist on the environment.

  ## Available schemas

  | Code | `systemCode` | `schemaVersion` | Accepted on |
  | --- | --- | --- | --- |
  | `:fa2` | `FA (2)` | `1-0E` | TEST only |
  | `:fa3` | `FA (3)` | `1-0E` | TEST, DEMO, PROD |
  | `:fa_pef3` | `FA_PEF (3)` | `2-1` | TEST, DEMO, PROD |
  | `:fa_kor_pef3` | `FA_KOR_PEF (3)` | `2-1` | TEST, DEMO, PROD |
  | `:fa_rr` | `FA_RR (1)` | `1-1E` | TEST, DEMO, PROD |

  **FA(2) is accepted only on the TEST environment.** Sending it to DEMO or
  production fails at session open, which is a confusing place to discover a schema
  problem — so `EhKsef.Sending.open_interactive/3` checks and says so plainly.

  See [Środowiska](https://github.com/CIRFMF/ksef-api/blob/main/srodowiska.md).
  """

  @typedoc "A form code, as KSeF expects it in a session request."
  @type t :: %__MODULE__{system_code: String.t(), schema_version: String.t(), value: String.t()}

  @enforce_keys [:system_code, :schema_version, :value]
  defstruct [:system_code, :schema_version, :value]

  @codes %{
    fa2: %{system_code: "FA (2)", schema_version: "1-0E", value: "FA"},
    fa3: %{system_code: "FA (3)", schema_version: "1-0E", value: "FA"},
    fa_pef3: %{system_code: "FA_PEF (3)", schema_version: "2-1", value: "FA_PEF"},
    fa_kor_pef3: %{system_code: "FA_KOR_PEF (3)", schema_version: "2-1", value: "FA_KOR_PEF"},
    fa_rr: %{system_code: "FA_RR (1)", schema_version: "1-1E", value: "FA_RR"}
  }

  # Only the TEST environment still accepts the older FA(2) schema.
  @test_only [:fa2]

  @doc """
  Builds a form code from its shorthand, or passes an explicit struct through.

  ## Examples

      iex> EhKsef.FormCode.new(:fa3)
      %EhKsef.FormCode{system_code: "FA (3)", schema_version: "1-0E", value: "FA"}

      iex> EhKsef.FormCode.new(:fa2).system_code
      "FA (2)"
  """
  @spec new(EhKsef.Types.form_code() | t()) :: t()
  def new(%__MODULE__{} = form_code), do: form_code

  def new(code) when is_map_key(@codes, code), do: struct!(__MODULE__, Map.fetch!(@codes, code))

  @doc """
  Whether a schema may be used on the given environment.

  ## Examples

      iex> EhKsef.FormCode.supported?(:fa2, :test)
      true

      iex> EhKsef.FormCode.supported?(:fa2, :prod)
      false

      iex> EhKsef.FormCode.supported?(:fa3, :prod)
      true
  """
  @spec supported?(EhKsef.Types.form_code() | t(), EhKsef.Types.environment()) :: boolean()
  def supported?(%__MODULE__{} = form_code, environment) do
    case Enum.find(@codes, fn {_code, attrs} -> attrs.system_code == form_code.system_code end) do
      {code, _attrs} -> supported?(code, environment)
      nil -> true
    end
  end

  def supported?(code, :test) when is_map_key(@codes, code), do: true
  def supported?(code, _environment) when is_map_key(@codes, code), do: code not in @test_only

  @doc """
  Renders the form code as the JSON object KSeF expects.

  ## Examples

      iex> EhKsef.FormCode.to_params(EhKsef.FormCode.new(:fa3))
      %{"systemCode" => "FA (3)", "schemaVersion" => "1-0E", "value" => "FA"}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{} = form_code) do
    %{
      "systemCode" => form_code.system_code,
      "schemaVersion" => form_code.schema_version,
      "value" => form_code.value
    }
  end
end
