defmodule EhKsef.Auth.TokenRequest do
  @moduledoc """
  Builds the `AuthTokenRequest` XML document that is signed with XAdES and posted
  to `POST /auth/xades-signature`.

  The document is small — a challenge, the context being authenticated for, and how
  KSeF should identify the signer from the certificate — but it must validate
  against the published schema, and any deviation is rejected outright.

  ## Schema versions

  Both accepted versions are structurally identical; only the namespace differs:

  | Version | Namespace |
  | --- | --- |
  | `:"2.0"` (default) | `http://ksef.mf.gov.pl/auth/token/2.0` |
  | `:"2.1"` | `http://ksef.mf.gov.pl/auth/token/2.1` |

  ## Subject identifier types

  This tells KSeF *how to read the signer's identity out of the certificate*:

    * `:certificate_subject` (default) — take the NIP (OID 2.5.4.97 or 2.5.4.5) or
      PESEL (2.5.4.5) from the certificate subject. This is the usual choice for a
      qualified personal certificate or a company seal.
    * `:certificate_fingerprint` — identify the signer by the certificate's
      fingerprint instead. Used when a specific certificate, rather than the person
      or company it names, was granted the permission.

  ## Reference

    * [Przygotowanie dokumentu XML](https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md#1-przygotowanie-dokumentu-xml-authtokenrequest)
    * [Schema v2.1](https://github.com/CIRFMF/ksef-api/blob/main/auth/schemy/schemat_auth_v2-1.xsd)
  """

  alias EhKsef.Auth.Challenge
  alias EhKsef.Context

  @typedoc "How KSeF should identify the signer from the signing certificate."
  @type subject_identifier_type :: :certificate_subject | :certificate_fingerprint

  @typedoc """
  Restricts which client IP addresses may use the resulting tokens.

  Every field is optional and at most ten entries each are accepted.

    * `:ip4_addresses` — exact addresses, e.g. `["192.0.2.10"]`.
    * `:ip4_ranges` — inclusive ranges, e.g. `["192.0.2.1-192.0.2.255"]`.
    * `:ip4_masks` — CIDR blocks, e.g. `["192.0.2.0/24"]`.
  """
  @type authorization_policy :: %{
          optional(:ip4_addresses) => [String.t()],
          optional(:ip4_ranges) => [String.t()],
          optional(:ip4_masks) => [String.t()]
        }

  @typedoc "A request document, before signing."
  @type t :: %__MODULE__{
          challenge: EhKsef.Types.challenge(),
          context: Context.t(),
          subject_identifier_type: subject_identifier_type(),
          authorization_policy: authorization_policy() | nil,
          schema_version: :"2.0" | :"2.1"
        }

  @enforce_keys [:challenge, :context]
  defstruct [
    :challenge,
    :context,
    :authorization_policy,
    subject_identifier_type: :certificate_subject,
    schema_version: :"2.0"
  ]

  @namespaces %{
    "2.0": "http://ksef.mf.gov.pl/auth/token/2.0",
    "2.1": "http://ksef.mf.gov.pl/auth/token/2.1"
  }

  @subject_identifier_types %{
    certificate_subject: "certificateSubject",
    certificate_fingerprint: "certificateFingerprint"
  }

  @doc """
  Builds a request from a challenge and a context.

  ## Options

    * `:subject_identifier_type` — `:certificate_subject` (default) or
      `:certificate_fingerprint`.
    * `:authorization_policy` — an IP allowlist for the resulting tokens.
    * `:schema_version` — `:"2.0"` (default) or `:"2.1"`.

  ## Examples

      iex> challenge = %EhKsef.Auth.Challenge{
      ...>   challenge: "20260901-CR-461EA5B000-537A6BA15D-D7",
      ...>   timestamp: ~U[2026-09-01 10:00:00Z],
      ...>   timestamp_ms: 1_756_720_800_000
      ...> }
      iex> request = EhKsef.Auth.TokenRequest.new(challenge, EhKsef.Context.nip("5265877635"))
      iex> {request.challenge, request.context.type, request.subject_identifier_type}
      {"20260901-CR-461EA5B000-537A6BA15D-D7", :nip, :certificate_subject}
  """
  @spec new(Challenge.t() | EhKsef.Types.challenge(), Context.t(), keyword()) :: t()
  def new(challenge, %Context{} = context, opts \\ []) do
    struct!(
      __MODULE__,
      [challenge: challenge_value(challenge), context: context] ++ opts
    )
  end

  @doc """
  Renders the request as an XML document, ready to be signed.

  The output has no insignificant whitespace between elements. That is deliberate:
  the document is digested after canonicalization, and while canonicalization would
  preserve any whitespace faithfully, keeping it out makes the signed bytes easier
  to reason about and to compare against other implementations.

  ## Examples

      iex> challenge = %EhKsef.Auth.Challenge{
      ...>   challenge: "20260901-CR-461EA5B000-537A6BA15D-D7",
      ...>   timestamp: ~U[2026-09-01 10:00:00Z],
      ...>   timestamp_ms: 1_756_720_800_000
      ...> }
      iex> challenge
      ...> |> EhKsef.Auth.TokenRequest.new(EhKsef.Context.nip("5265877635"))
      ...> |> EhKsef.Auth.TokenRequest.to_xml()
      ~s(<?xml version="1.0" encoding="UTF-8"?><AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0"><Challenge>20260901-CR-461EA5B000-537A6BA15D-D7</Challenge><ContextIdentifier><Nip>5265877635</Nip></ContextIdentifier><SubjectIdentifierType>certificateSubject</SubjectIdentifierType></AuthTokenRequest>)
  """
  @spec to_xml(t()) :: binary()
  def to_xml(%__MODULE__{} = request) do
    element = Context.element_name(request.context)

    IO.iodata_to_binary([
      ~s(<?xml version="1.0" encoding="UTF-8"?>),
      ~s(<AuthTokenRequest xmlns="#{namespace(request.schema_version)}">),
      "<Challenge>",
      escape(request.challenge),
      "</Challenge>",
      "<ContextIdentifier><",
      element,
      ">",
      escape(request.context.value),
      "</",
      element,
      "></ContextIdentifier>",
      "<SubjectIdentifierType>",
      subject_identifier_type(request.subject_identifier_type),
      "</SubjectIdentifierType>",
      authorization_policy_xml(request.authorization_policy),
      "</AuthTokenRequest>"
    ])
  end

  @doc """
  Returns the XML namespace for a schema version.

  ## Examples

      iex> EhKsef.Auth.TokenRequest.namespace(:"2.1")
      "http://ksef.mf.gov.pl/auth/token/2.1"
  """
  @spec namespace(:"2.0" | :"2.1") :: String.t()
  def namespace(version), do: Map.fetch!(@namespaces, version)

  # --- Private --------------------------------------------------------------

  @spec challenge_value(Challenge.t() | String.t()) :: String.t()
  defp challenge_value(%Challenge{challenge: challenge}), do: challenge
  defp challenge_value(challenge) when is_binary(challenge), do: challenge

  @spec subject_identifier_type(subject_identifier_type()) :: String.t()
  defp subject_identifier_type(type), do: Map.fetch!(@subject_identifier_types, type)

  @spec authorization_policy_xml(authorization_policy() | nil) :: [iodata()]
  defp authorization_policy_xml(nil), do: []

  defp authorization_policy_xml(policy) do
    entries =
      [
        {:ip4_addresses, "Ip4Address"},
        {:ip4_ranges, "Ip4Range"},
        {:ip4_masks, "Ip4Mask"}
      ]
      |> Enum.flat_map(fn {key, element} ->
        policy
        |> Map.get(key, [])
        |> Enum.map(&["<", element, ">", escape(&1), "</", element, ">"])
      end)

    case entries do
      [] ->
        []

      _any ->
        ["<AuthorizationPolicy><AllowedIps>", entries, "</AllowedIps></AuthorizationPolicy>"]
    end
  end

  @spec escape(String.t()) :: String.t()
  defp escape(text) do
    text
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
  end
end
