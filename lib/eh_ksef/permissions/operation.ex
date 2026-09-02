defmodule EhKsef.Permissions.Operation do
  @moduledoc """
  An asynchronous grant or revocation, and how far KSeF has got with it.

  `EhKsef.Permissions.revoke/3` answers **HTTP 202 Accepted**, not "revoked". The
  permission is still in force at that moment. `EhKsef.Permissions.operation_status/3`
  reports the real outcome, and `EhKsef.Permissions.await_operation/4` polls until it
  settles.

  ## The status code is in the body

  `GET /permissions/operations/{referenceNumber}` answers HTTP 200 whether the
  operation succeeded or failed; `:status_code` is the actual result. Anything at or
  above 300 is a failure and `EhKsef.Permissions.operation_status/3` returns it as an
  `EhKsef.Error`, so you never see an `{:ok, _}` for a revocation that did not happen.

  | Code | Meaning |
  | --- | --- |
  | 100 | Accepted, still processing |
  | 200 | Succeeded |
  | 400 | Failed |
  | 410 | The identifiers given are inconsistent, or wrongly related |
  | 420 | The credentials used lack the permission for this operation |
  | 430 | The context does not have the required role |
  | 440 | Not allowed for this combination of identifiers |
  | 450 | Not allowed for this identifier or its type |
  | 500 | Unknown error |
  | 550 | Cancelled by KSeF internally — retry later |

  **The 410 in that table is not HTTP 410.** In the body it means the identifiers
  disagree; as an HTTP status it means the operation record has expired, which happens
  after `EhKsef.Limits.permission_operation_retention_days/0` days and surfaces as
  `EhKsef.Error` of kind `:gone`. Poll to a settled state rather than storing a
  reference number to check next week.

  See [Odbieranie uprawnień](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md#odebranie-uprawnie%C5%84).
  """

  @typedoc """
  A grant or revocation in flight.

  `:status_code` is `nil` on the struct returned by `EhKsef.Permissions.revoke/3`,
  which carries only the reference number KSeF answered with.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          status_code: integer() | nil,
          status_description: String.t() | nil,
          status_details: [String.t()]
        }

  @enforce_keys [:reference_number]
  defstruct [:reference_number, :status_code, :status_description, status_details: []]

  @doc """
  Decodes the body of `DELETE /permissions/common/grants/{permissionId}`.

  The response carries a reference number and nothing else — the operation has been
  accepted, not performed.

  ## Examples

      iex> {:ok, operation} =
      ...>   EhKsef.Permissions.Operation.from_api(%{"referenceNumber" => "20260902-PS-ABC-1"})
      iex> {operation.reference_number, operation.status_code}
      {"20260902-PS-ABC-1", nil}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"referenceNumber" => reference}) when is_binary(reference),
    do: {:ok, %__MODULE__{reference_number: reference}}

  def from_api(body),
    do:
      {:error,
       EhKsef.Error.new(:api, "a permissions operation carried no reference number", raw: body)}

  @doc """
  Decodes the body of `GET /permissions/operations/{referenceNumber}` onto a known
  reference number.

  The response body carries the status but not the reference number, so it is passed
  in.

  ## Examples

      iex> body = %{"status" => %{"code" => 200, "description" => "Sukces"}}
      iex> {:ok, operation} =
      ...>   EhKsef.Permissions.Operation.status_from_api(body, "20260902-PS-ABC-1")
      iex> {operation.status_code, operation.status_description}
      {200, "Sukces"}
  """
  @spec status_from_api(map(), EhKsef.Types.reference_number()) ::
          {:ok, t()} | {:error, EhKsef.Error.t()}
  def status_from_api(%{"status" => %{} = status}, reference) when is_binary(reference) do
    {:ok,
     %__MODULE__{
       reference_number: reference,
       status_code: status["code"],
       status_description: status["description"],
       status_details: status |> Map.get("details", []) |> List.wrap()
     }}
  end

  def status_from_api(body, _reference),
    do:
      {:error,
       EhKsef.Error.new(:api, "the operation status response carried no status", raw: body)}

  @doc """
  Whether KSeF has finished with this operation, successfully or not.

  A `nil` code is not settled: it is what `EhKsef.Permissions.revoke/3` returns before
  anything has been polled.

  ## Examples

      iex> EhKsef.Permissions.Operation.settled?(%EhKsef.Permissions.Operation{
      ...>   reference_number: "r",
      ...>   status_code: 100
      ...> })
      false

      iex> EhKsef.Permissions.Operation.settled?(%EhKsef.Permissions.Operation{
      ...>   reference_number: "r",
      ...>   status_code: 200
      ...> })
      true
  """
  @spec settled?(t()) :: boolean()
  def settled?(%__MODULE__{status_code: code}) when is_integer(code), do: code >= 200
  def settled?(%__MODULE__{}), do: false

  @doc """
  Whether this operation succeeded.

  ## Examples

      iex> EhKsef.Permissions.Operation.successful?(%EhKsef.Permissions.Operation{
      ...>   reference_number: "r",
      ...>   status_code: 200
      ...> })
      true

      iex> EhKsef.Permissions.Operation.successful?(%EhKsef.Permissions.Operation{
      ...>   reference_number: "r",
      ...>   status_code: 420
      ...> })
      false
  """
  @spec successful?(t()) :: boolean()
  def successful?(%__MODULE__{status_code: code}) when is_integer(code),
    do: code in 200..299

  def successful?(%__MODULE__{}), do: false
end
