defmodule EhKsef.Limits.Subject do
  @moduledoc """
  Certificate ceilings for the authenticated subject, from `GET /limits/subject`.

  ## Which of the two certificate-limit endpoints you want

  This one reports the *ceilings* configured for the subject. `GET
  /certificates/limits`, wrapped by `EhKsef.Certificates.limits/2`, reports what is
  *left* of them plus KSeF's own verdict in `can_request?`.

  Before enrolling, `EhKsef.Certificates.limits/2` is almost always the one you want:
  a ceiling alone cannot tell you whether another request will be accepted. Read this
  endpoint when you need the configured maximum itself — to show it in an interface,
  or to notice that the Ministry changed it.

  ## Both fields can be absent

  Neither is required by the specification, and both arrive as `nil` when KSeF does
  not report them. `nil` means *unknown*, never *unlimited* and never *zero* —
  treating it as either is how a limit check silently passes.
  """

  @typedoc """
  Configured maxima, each `nil` when KSeF did not report it.

    * `:max_enrollments` — certificate *requests* the subject may have.
    * `:max_certificates` — certificates the subject may hold at once.
  """
  @type t :: %__MODULE__{
          max_enrollments: non_neg_integer() | nil,
          max_certificates: non_neg_integer() | nil
        }

  defstruct [:max_enrollments, :max_certificates]

  @doc """
  Decodes the body of `GET /limits/subject`.

  ## Examples

      iex> body = %{
      ...>   "enrollment" => %{"maxEnrollments" => 10},
      ...>   "certificate" => %{"maxCertificates" => 3}
      ...> }
      iex> {:ok, limits} = EhKsef.Limits.Subject.from_api(body)
      iex> {limits.max_enrollments, limits.max_certificates}
      {10, 3}

  An absent section decodes to `nil` rather than failing, because the specification
  marks both nullable:

      iex> {:ok, limits} = EhKsef.Limits.Subject.from_api(%{"certificate" => nil})
      iex> {limits.max_enrollments, limits.max_certificates}
      {nil, nil}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(body) when is_map(body) do
    {:ok,
     %__MODULE__{
       max_enrollments: value(body["enrollment"], "maxEnrollments"),
       max_certificates: value(body["certificate"], "maxCertificates")
     }}
  end

  def from_api(body),
    do: {:error, EhKsef.Error.new(:api, "expected a subject limits object", raw: body)}

  @spec value(term(), String.t()) :: non_neg_integer() | nil
  defp value(section, key) when is_map(section) do
    case section[key] do
      value when is_integer(value) -> value
      _absent -> nil
    end
  end

  defp value(_section, _key), do: nil
end
