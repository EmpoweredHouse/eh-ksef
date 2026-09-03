defmodule EhKsef.Limits.SessionLimits do
  @moduledoc """
  What one *sending* session may carry: how many invoices, and how large each may be.

  Held twice by `EhKsef.Limits.Context`, once for online sessions and once for batch.

  The name repeats itself because `EhKsef.Limits.Session` would be a third unrelated
  thing called a session, after `EhKsef.Session` (authentication) and
  `EhKsef.Sending.Session` (sending). These are the caps on the latter.
  """

  @typedoc """
  Caps in force for the authenticated context.

    * `:max_invoices` — invoices accepted in a single sending session.
    * `:max_invoice_size_mb` — largest single invoice, **in megabytes as KSeF reports
      them**. The value is passed through undivided and unconverted: the
      specification says "MB" without saying whether it means 10⁶ or 2²⁰ bytes, and
      guessing on the caller's behalf is how an invoice that should fit gets rejected
      at 4% over. `EhKsef.Limits.batch_part_max_bytes/0` documents where the
      Ministry's own guide does commit to decimal megabytes.
    * `:max_invoice_with_attachment_size_mb` — the same cap for an invoice carrying an
      attachment. Attachments require a separate KSeF authorisation; without it this
      number is academic.
  """
  @type t :: %__MODULE__{
          max_invoices: non_neg_integer(),
          max_invoice_size_mb: non_neg_integer(),
          max_invoice_with_attachment_size_mb: non_neg_integer()
        }

  @enforce_keys [:max_invoices, :max_invoice_size_mb, :max_invoice_with_attachment_size_mb]
  defstruct [:max_invoices, :max_invoice_size_mb, :max_invoice_with_attachment_size_mb]

  @doc """
  Decodes one session's caps out of `GET /limits/context`.

  ## Examples

      iex> body = %{
      ...>   "maxInvoices" => 10_000,
      ...>   "maxInvoiceSizeInMB" => 1,
      ...>   "maxInvoiceWithAttachmentSizeInMB" => 6
      ...> }
      iex> {:ok, limits} = EhKsef.Limits.SessionLimits.from_api(body)
      iex> {limits.max_invoices, limits.max_invoice_size_mb}
      {10_000, 1}
  """
  @spec from_api(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(%{
        "maxInvoices" => invoices,
        "maxInvoiceSizeInMB" => size,
        "maxInvoiceWithAttachmentSizeInMB" => with_attachment
      })
      when is_integer(invoices) and is_integer(size) and is_integer(with_attachment) do
    {:ok,
     %__MODULE__{
       max_invoices: invoices,
       max_invoice_size_mb: size,
       max_invoice_with_attachment_size_mb: with_attachment
     }}
  end

  def from_api(body) do
    {:error,
     EhKsef.Error.new(
       :api,
       "session limits need integer `maxInvoices`, `maxInvoiceSizeInMB` and " <>
         "`maxInvoiceWithAttachmentSizeInMB`",
       raw: body
     )}
  end
end
