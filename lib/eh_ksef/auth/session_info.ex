defmodule EhKsef.Auth.SessionInfo do
  @moduledoc """
  One authentication session as reported by `GET /auth/sessions`.

  This describes a *session* — an authentication that produced a token pair — not
  a sending session (`EhKsef.Sending`). KSeF keeps these listed for as long as the
  refresh token lives, which lets you find and revoke sessions opened elsewhere.

  ## Reference

    * [Aktywne sesje](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Aktywne-sesje)
    * [`auth/sesje.md`](https://github.com/CIRFMF/ksef-api/blob/main/auth/sesje.md)
  """

  @typedoc """
  How the holder proved their identity.

  `:qualified_signature` and `:qualified_seal` come from the XAdES path, `:token`
  from a KSeF token, `:internal_certificate` from a KSeF-issued certificate.
  """
  @type method ::
          :token
          | :trusted_profile
          | :internal_certificate
          | :qualified_signature
          | :qualified_seal
          | :personal_signature
          | :peppol_signature
          | {:unknown, String.t()}

  @typedoc "A listed authentication session."
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          started_at: DateTime.t() | nil,
          method: method() | nil,
          method_category: String.t() | nil,
          method_code: String.t() | nil,
          status_code: integer() | nil,
          status_description: String.t() | nil,
          current?: boolean(),
          token_redeemed?: boolean(),
          last_refreshed_at: DateTime.t() | nil,
          refresh_token_valid_until: DateTime.t() | nil
        }

  @enforce_keys [:reference_number]
  defstruct [
    :reference_number,
    :started_at,
    :method,
    :method_category,
    :method_code,
    :status_code,
    :status_description,
    :last_refreshed_at,
    :refresh_token_valid_until,
    current?: false,
    token_redeemed?: false
  ]

  @methods %{
    "Token" => :token,
    "TrustedProfile" => :trusted_profile,
    "InternalCertificate" => :internal_certificate,
    "QualifiedSignature" => :qualified_signature,
    "QualifiedSeal" => :qualified_seal,
    "PersonalSignature" => :personal_signature,
    "PeppolSignature" => :peppol_signature
  }

  @doc """
  Builds a session from one `items` entry of the API response.

  ## Examples

      iex> EhKsef.Auth.SessionInfo.from_api(%{
      ...>   "referenceNumber" => "20260901-AU-ABC",
      ...>   "authenticationMethod" => "QualifiedSignature",
      ...>   "isCurrent" => true,
      ...>   "status" => %{"code" => 200, "description" => "Sukces"}
      ...> })
      %EhKsef.Auth.SessionInfo{
        reference_number: "20260901-AU-ABC",
        method: :qualified_signature,
        current?: true,
        status_code: 200,
        status_description: "Sukces",
        token_redeemed?: false
      }
  """
  @spec from_api(map()) :: t()
  def from_api(%{} = payload) do
    status = Map.get(payload, "status") || %{}
    info = Map.get(payload, "authenticationMethodInfo") || %{}

    %__MODULE__{
      reference_number: payload["referenceNumber"],
      started_at: datetime(payload["startDate"]),
      method: method(payload["authenticationMethod"]),
      method_category: info["category"],
      method_code: info["code"],
      status_code: status["code"],
      status_description: status["description"],
      current?: payload["isCurrent"] == true,
      token_redeemed?: payload["isTokenRedeemed"] == true,
      last_refreshed_at: datetime(payload["lastTokenRefreshDate"]),
      refresh_token_valid_until: datetime(payload["refreshTokenValidUntil"])
    }
  end

  @doc """
  Whether the session completed authentication successfully.

  ## Examples

      iex> EhKsef.Auth.SessionInfo.successful?(%EhKsef.Auth.SessionInfo{
      ...>   reference_number: "x", status_code: 200})
      true

      iex> EhKsef.Auth.SessionInfo.successful?(%EhKsef.Auth.SessionInfo{
      ...>   reference_number: "x", status_code: 415})
      false
  """
  @spec successful?(t()) :: boolean()
  def successful?(%__MODULE__{status_code: code}) when is_integer(code),
    do: code >= 200 and code < 300

  def successful?(%__MODULE__{}), do: false

  # No method is `nil`, not `{:unknown, ""}`: an empty word would pass for one KSeF sent.
  @spec method(term()) :: method() | nil
  defp method(value) when is_binary(value), do: Map.get(@methods, value, {:unknown, value})
  defp method(_value), do: nil

  @spec datetime(String.t() | nil) :: DateTime.t() | nil
  defp datetime(nil), do: nil

  defp datetime(value) when is_binary(value) do
    case DateTime.from_iso8601(value) do
      {:ok, datetime, _offset} -> datetime
      _invalid -> nil
    end
  end
end
