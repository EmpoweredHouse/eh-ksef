defmodule EhKsef.Sending.Session do
  @moduledoc """
  An open sending session — the handle returned when you start submitting invoices.

  Not to be confused with `EhKsef.Session`, which is the *authentication* session and
  the credential this one is opened with. A sending session is scoped to one
  submission: it accepts invoices, and closing it produces the UPO.

  Produced by `EhKsef.Sending.open_interactive/3` and `EhKsef.Sending.open_batch/4`.

  ## Modes

  | `:mode` | Opened by | Invoices arrive |
  | --- | --- | --- |
  | `:interactive` | `EhKsef.Sending.open_interactive/3` | one per request |
  | `:batch` | `EhKsef.Sending.open_batch/4` | as an uploaded package |

  The mode is carried on the struct because closing is the one operation whose
  endpoint depends on it. That is why `EhKsef.Sending.close/3` takes this struct and
  not a bare reference number: a reference alone cannot say which endpoint to call,
  and guessing would close nothing while reporting success.

  ## Storing one

  Only `:reference_number` and `:mode` are needed to check status, list invoices,
  fetch UPO or close. If you persist a session and pick it up in another process,
  rebuild it with `new/2` rather than storing the struct — the encryption key is a
  secret, and everything else is recoverable from KSeF.

      sending = EhKsef.Sending.Session.new(:batch, stored_reference)
      :ok = EhKsef.Sending.close(config, session, sending)
  """

  alias EhKsef.Crypto.Encryption
  alias EhKsef.Sending.UploadRequest

  @typedoc "Which kind of sending session this is."
  @type mode :: :interactive | :batch

  @typedoc """
  An open sending session.

    * `:encryption` — the key its invoices are encrypted with, needed by
      `EhKsef.Sending.send_invoice/5`. `nil` on a session rebuilt with `new/2`, which
      can still be closed and inspected but not sent to.
    * `:upload_requests` — batch only: where to upload each package part.
  """
  @type t :: %__MODULE__{
          mode: mode(),
          reference_number: EhKsef.Types.reference_number(),
          valid_until: DateTime.t() | nil,
          encryption: Encryption.t() | nil,
          upload_requests: [UploadRequest.t()]
        }

  @enforce_keys [:mode, :reference_number]
  defstruct [:mode, :reference_number, :valid_until, :encryption, upload_requests: []]

  @doc """
  Rebuilds a session handle from a stored reference number and its mode.

  For picking up a session opened elsewhere — another process, an earlier run. The
  result has no encryption key, so it cannot be used with
  `EhKsef.Sending.send_invoice/5`; everything that needs only the reference works.

  ## Examples

      iex> sending = EhKsef.Sending.Session.new(:batch, "20260901-BI-ABC")
      iex> {sending.mode, sending.reference_number, sending.encryption}
      {:batch, "20260901-BI-ABC", nil}
  """
  @spec new(mode(), EhKsef.Types.reference_number()) :: t()
  def new(mode, reference_number)
      when mode in [:interactive, :batch] and is_binary(reference_number),
      do: %__MODULE__{mode: mode, reference_number: reference_number}

  @doc """
  Decodes the body of `POST /sessions/online` or `POST /sessions/batch`.

  `encryption` is threaded through rather than read from the response: KSeF echoes
  neither the key nor the IV, and the caller's copy is the only one that exists.

  ## Examples

      iex> body = %{"referenceNumber" => "20260901-EE-ABC", "validUntil" => "2026-09-01T22:00:00+00:00"}
      iex> {:ok, sending} = EhKsef.Sending.Session.from_api(body, :interactive, nil)
      iex> {sending.mode, sending.reference_number, sending.valid_until}
      {:interactive, "20260901-EE-ABC", ~U[2026-09-01 22:00:00Z]}
  """
  @spec from_api(map(), mode(), Encryption.t() | nil) ::
          {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"referenceNumber" => reference} = body, mode, encryption)
      when is_binary(reference) and mode in [:interactive, :batch] do
    with {:ok, upload_requests} <- upload_requests(body) do
      {:ok,
       %__MODULE__{
         mode: mode,
         reference_number: reference,
         valid_until: EhKsef.Util.parse_datetime(body["validUntil"]),
         encryption: encryption,
         upload_requests: upload_requests
       }}
    end
  end

  def from_api(body, _mode, _encryption) do
    {:error, EhKsef.Error.new(:api, "the session response has no `referenceNumber`", raw: body)}
  end

  @spec upload_requests(map()) :: {:ok, [UploadRequest.t()]} | {:error, EhKsef.Error.t()}
  defp upload_requests(body) do
    body
    |> Map.get("partUploadRequests", [])
    |> List.wrap()
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case UploadRequest.from_api(entry) do
        {:ok, request} -> {:cont, {:ok, [request | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, requests} -> {:ok, Enum.reverse(requests)}
      error -> error
    end
  end
end
