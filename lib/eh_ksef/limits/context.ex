defmodule EhKsef.Limits.Context do
  @moduledoc """
  Sending caps in force for the authenticated context, from `GET /limits/context`.

  These are not rate limits. They are the shape of what a sending session will
  accept — invoice count and invoice size — and they are worth reading *before*
  building a batch rather than after uploading one. KSeF rejects an oversized part
  with code 21405, which names no field.

  The caps are per context, so a bureau reads different numbers depending on whose
  NIP it is working in. See `EhKsef.Context`.
  """

  alias EhKsef.Limits.SessionLimits

  @typedoc """
  Caps for both kinds of sending session.

  Both are always present. They frequently differ — a batch session exists to carry
  more than an online one — so pick the field matching the session you are about to
  open, rather than assuming one number governs both.
  """
  @type t :: %__MODULE__{
          online_session: SessionLimits.t(),
          batch_session: SessionLimits.t()
        }

  @enforce_keys [:online_session, :batch_session]
  defstruct [:online_session, :batch_session]

  @doc """
  Decodes the body of `GET /limits/context`.

  ## Examples

      iex> session = %{
      ...>   "maxInvoices" => 10_000,
      ...>   "maxInvoiceSizeInMB" => 1,
      ...>   "maxInvoiceWithAttachmentSizeInMB" => 6
      ...> }
      iex> body = %{"onlineSession" => session, "batchSession" => session}
      iex> {:ok, limits} = EhKsef.Limits.Context.from_api(body)
      iex> limits.batch_session.max_invoices
      10_000
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{"onlineSession" => online, "batchSession" => batch})
      when is_map(online) and is_map(batch) do
    with {:ok, online} <- SessionLimits.from_api(online),
         {:ok, batch} <- SessionLimits.from_api(batch) do
      {:ok, %__MODULE__{online_session: online, batch_session: batch}}
    end
  end

  def from_api(body) do
    {:error,
     EhKsef.Error.new(
       :api,
       "the context limits response needs `onlineSession` and `batchSession` objects",
       raw: body
     )}
  end
end
