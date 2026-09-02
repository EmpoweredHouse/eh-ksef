defmodule EhKsef.Invoices.Export do
  @moduledoc """
  The state of an asynchronous invoice export, from `POST /invoices/exports` and
  `GET /invoices/exports/{referenceNumber}`.

  An export packages many invoices into an encrypted archive, which is far cheaper
  than fetching them one at a time. The package is split into parts of at most 50 MB
  (`EhKsef.Limits.export_part_max_bytes/0`), each separately AES-256-CBC encrypted with
  the key the export was started with, and each with a hash for the ciphertext *and*
  the plaintext.

  ## The key travels with the export

  KSeF encrypts the package with your AES key and **does not store it**. Lose the key
  and the package is unreadable — there is no recovery, and no error until you try to
  decrypt. So `:encryption` is part of this struct: `EhKsef.Invoices.export/4` puts the
  key it used here, whether you supplied it or it was generated for you, and
  `EhKsef.Invoices.download_export/3` reads it back from the same place.

  Persist it if the download happens in another process or a later run — it is the
  only copy in existence. Note it is a live secret, redacted from `inspect/2`.

  ## Truncation

  An export stops at 10 000 invoices or 1 GB compressed, whichever comes first. When
  it does, `truncated?` is `true` and the `last_*` dates say where to resume: start
  another export anchored there and repeat until `truncated?` is `false`.
  `EhKsef.Invoices.download_export/3` reports this rather than silently returning a
  partial result.

  See [Eksport paczki faktur](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Pobieranie-faktur/paths/~1invoices~1exports/post).
  """

  @typedoc """
  One downloadable part of the package.

    * `:hash` / `:size` — of the decrypted part.
    * `:encrypted_hash` / `:encrypted_size` — of the bytes as downloaded. Verify
      this *before* decrypting, so a corrupted download is caught as corruption
      rather than as a decryption failure.
  """
  @type part :: %{
          ordinal: integer(),
          name: String.t() | nil,
          method: String.t(),
          url: String.t(),
          size: integer() | nil,
          hash: String.t() | nil,
          encrypted_size: integer() | nil,
          encrypted_hash: String.t() | nil,
          expires_at: DateTime.t() | nil
        }

  @typedoc """
  An export in progress, or finished.

  `:encryption` is the key the package is encrypted with. It is `nil` only on an
  export reconstructed by hand; every export this library starts carries its key.
  """
  @type t :: %__MODULE__{
          reference_number: EhKsef.Types.reference_number(),
          encryption: EhKsef.Crypto.Encryption.t() | nil,
          status_code: integer() | nil,
          status_description: String.t() | nil,
          completed_at: DateTime.t() | nil,
          expires_at: DateTime.t() | nil,
          invoice_count: integer() | nil,
          size: integer() | nil,
          parts: [part()],
          truncated?: boolean(),
          last_issue_date: Date.t() | nil,
          last_invoicing_date: DateTime.t() | nil,
          last_permanent_storage_date: DateTime.t() | nil,
          permanent_storage_hwm_date: DateTime.t() | nil
        }

  @enforce_keys [:reference_number]
  defstruct [
    :reference_number,
    :encryption,
    :status_code,
    :status_description,
    :completed_at,
    :expires_at,
    :invoice_count,
    :size,
    :last_issue_date,
    :last_invoicing_date,
    :last_permanent_storage_date,
    :permanent_storage_hwm_date,
    parts: [],
    truncated?: false
  ]

  @doc """
  Decodes the body of `POST /invoices/exports`.

  ## Examples

      iex> {:ok, export} = EhKsef.Invoices.Export.from_submission(%{"referenceNumber" => "20260901-EX-ABC"})
      iex> export.reference_number
      "20260901-EX-ABC"
  """
  @spec from_submission(map()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_submission(%{"referenceNumber" => reference_number}) when is_binary(reference_number),
    do: {:ok, %__MODULE__{reference_number: reference_number}}

  def from_submission(body),
    do:
      {:error, EhKsef.Error.new(:api, "the export response has no `referenceNumber`", raw: body)}

  @doc """
  Decodes the body of `GET /invoices/exports/{referenceNumber}`.

  ## Examples

      iex> body = %{
      ...>   "status" => %{"code" => 200, "description" => "Zakończony"},
      ...>   "package" => %{
      ...>     "invoiceCount" => 42,
      ...>     "size" => 1024,
      ...>     "isTruncated" => false,
      ...>     "parts" => [%{
      ...>       "ordinalNumber" => 1, "partName" => "part_1", "method" => "GET",
      ...>       "url" => "https://example.test/1", "partSize" => 512, "partHash" => "abc",
      ...>       "encryptedPartSize" => 528, "encryptedPartHash" => "def"
      ...>     }]
      ...>   }
      ...> }
      iex> {:ok, export} = EhKsef.Invoices.Export.from_status(body, "20260901-EX-ABC")
      iex> {export.invoice_count, length(export.parts), hd(export.parts).url}
      {42, 1, "https://example.test/1"}
  """
  @spec from_status(map(), EhKsef.Types.reference_number()) ::
          {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_status(%{} = body, reference_number) do
    status = Map.get(body, "status") || %{}
    package = Map.get(body, "package") || %{}

    {:ok,
     %__MODULE__{
       reference_number: reference_number,
       status_code: status["code"],
       status_description: status["description"],
       completed_at: EhKsef.Util.parse_datetime(body["completedDate"]),
       expires_at: EhKsef.Util.parse_datetime(body["packageExpirationDate"]),
       invoice_count: package["invoiceCount"],
       size: package["size"],
       parts: package |> Map.get("parts", []) |> Enum.map(&part/1),
       truncated?: Map.get(package, "isTruncated", false),
       last_issue_date: parse_date(package["lastIssueDate"]),
       last_invoicing_date: EhKsef.Util.parse_datetime(package["lastInvoicingDate"]),
       last_permanent_storage_date:
         EhKsef.Util.parse_datetime(package["lastPermanentStorageDate"]),
       permanent_storage_hwm_date: EhKsef.Util.parse_datetime(package["permanentStorageHwmDate"])
     }}
  end

  @doc """
  Whether the package is ready to download.

  ## Examples

      iex> EhKsef.Invoices.Export.ready?(%EhKsef.Invoices.Export{
      ...>   reference_number: "r", status_code: 200, parts: [%{ordinal: 1}]
      ...> })
      true

      iex> EhKsef.Invoices.Export.ready?(%EhKsef.Invoices.Export{reference_number: "r", status_code: 150})
      false
  """
  @spec ready?(t()) :: boolean()
  def ready?(%__MODULE__{status_code: code, parts: parts}) when is_integer(code),
    do: code in 200..299 and parts != []

  def ready?(%__MODULE__{}), do: false

  @doc """
  Whether KSeF failed to build the package.

  ## Examples

      iex> EhKsef.Invoices.Export.failed?(%EhKsef.Invoices.Export{reference_number: "r", status_code: 500})
      true
  """
  @spec failed?(t()) :: boolean()
  def failed?(%__MODULE__{status_code: code}) when is_integer(code), do: code >= 400
  def failed?(%__MODULE__{}), do: false

  @doc """
  Returns the date to anchor the next export at when this one was truncated, or
  `nil` when it was complete.

  Picks whichever `last_*` date matches the `date_type` the export filtered on.

  ## Examples

      iex> export = %EhKsef.Invoices.Export{
      ...>   reference_number: "r",
      ...>   truncated?: true,
      ...>   last_permanent_storage_date: ~U[2026-09-01 12:00:00Z]
      ...> }
      iex> EhKsef.Invoices.Export.resume_from(export, :permanent_storage)
      ~U[2026-09-01 12:00:00Z]

      iex> EhKsef.Invoices.Export.resume_from(%EhKsef.Invoices.Export{reference_number: "r"}, :permanent_storage)
      nil
  """
  @spec resume_from(t(), EhKsef.Types.date_type()) :: DateTime.t() | nil
  def resume_from(%__MODULE__{truncated?: false}, _date_type), do: nil

  def resume_from(%__MODULE__{} = export, :permanent_storage),
    do: export.last_permanent_storage_date

  def resume_from(%__MODULE__{} = export, :invoicing), do: export.last_invoicing_date

  def resume_from(%__MODULE__{last_issue_date: nil}, :issue), do: nil

  def resume_from(%__MODULE__{last_issue_date: date}, :issue),
    do: DateTime.new!(date, ~T[00:00:00], "Etc/UTC")

  # --- Private --------------------------------------------------------------

  @spec part(map()) :: part()
  defp part(%{} = entry) do
    %{
      ordinal: entry["ordinalNumber"],
      name: entry["partName"],
      method: entry["method"] || "GET",
      url: entry["url"],
      size: entry["partSize"],
      hash: entry["partHash"],
      encrypted_size: entry["encryptedPartSize"],
      encrypted_hash: entry["encryptedPartHash"],
      expires_at: EhKsef.Util.parse_datetime(entry["expirationDate"])
    }
  end

  @spec parse_date(term()) :: Date.t() | nil
  defp parse_date(value) when is_binary(value) do
    case Date.from_iso8601(value) do
      {:ok, date} -> date
      {:error, _reason} -> nil
    end
  end

  defp parse_date(_value), do: nil
end
