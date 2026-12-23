defmodule EhKsef.UPO do
  @moduledoc """
  Parsing the UPO — *Urzędowe Poświadczenie Odbioru*, the official confirmation of
  receipt.

  The UPO is the **legal proof** an invoice was issued through KSeF. It is a signed
  XML document, and its signature is what makes it evidence. So:

  > Keep the original XML, not just the parsed struct. This module reads a UPO; it
  > does not preserve or verify the signature, and a parsed struct is not proof of
  > anything.

  `parse/1` extracts identifiers and timestamps for indexing and display. The
  document itself belongs in durable storage.

  Two kinds are issued: one per invoice, and one collective per closed sending
  session. `EhKsef.Sending.invoice_upo/5` and `EhKsef.Sending.session_upo/4` fetch
  them.

  See [Sesja: sprawdzenie stanu i pobranie UPO](https://github.com/CIRFMF/ksef-api/blob/main/faktury/sesje/sesja-sprawdzenie-stanu-i-pobranie-upo.md).
  """

  import SweetXml, only: [sigil_x: 2, xpath: 2]

  @typedoc "One invoice's entry in a UPO."
  @type entry :: %{
          ksef_number: EhKsef.Types.ksef_number() | nil,
          invoice_number: String.t() | nil,
          seller_nip: EhKsef.Types.nip() | nil,
          issue_date: Date.t() | nil,
          submitted_at: DateTime.t() | nil,
          invoice_hash: String.t() | nil,
          acceptance_date: DateTime.t() | nil
        }

  @typedoc """
  A parsed UPO.

    * `:reference_number` — the UPO's own identifier.
    * `:document_date` — when KSeF issued the confirmation.
    * `:entries` — one per confirmed invoice; a collective UPO has many.
    * `:raw_xml` — the original document. **This is the evidence**; the rest is
      convenience.
  """
  @type t :: %__MODULE__{
          reference_number: String.t() | nil,
          document_date: DateTime.t() | nil,
          issuer: String.t() | nil,
          entries: [entry()],
          raw_xml: binary()
        }

  @enforce_keys [:raw_xml]
  defstruct [:reference_number, :document_date, :issuer, :raw_xml, entries: []]

  @doc """
  Parses a UPO document.

  Matches on `local-name()` throughout, so it is unaffected by the UPO schema's
  namespace changing between revisions.

  A document with a document type declaration (`<!DOCTYPE …>`) is refused.

  The original XML is always kept in `:raw_xml` — losing it would mean losing the
  proof.

  ## Examples

      iex> xml = ~s(<Potwierdzenie><NumerReferencyjnySesji>20260901-SO-ABC</NumerReferencyjnySesji><Dokument><NumerKSeFDokumentu>5265877635-20260901-01ABCDEF1234-7A</NumerKSeFDokumentu></Dokument></Potwierdzenie>)
      iex> {:ok, upo} = EhKsef.UPO.parse(xml)
      iex> {upo.reference_number, length(upo.entries)}
      {"20260901-SO-ABC", 1}

      iex> {:error, error} = EhKsef.UPO.parse("<not-xml")
      iex> error.kind
      :validation
  """
  @spec parse(binary()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def parse(xml) when is_binary(xml) do
    document = xml |> :erlang.binary_to_list() |> EhKsef.XML.scan!()

    {:ok,
     %__MODULE__{
       reference_number: presence(text(document, "NumerReferencyjnySesji")),
       document_date: EhKsef.Util.parse_datetime(text(document, "DataPrzeslaniaDokumentu")),
       issuer: presence(text(document, "NazwaPodmiotuPrzyjmujacego")),
       entries: entries(document),
       raw_xml: xml
     }}
  rescue
    error ->
      {:error,
       EhKsef.Error.new(:validation, "the UPO could not be parsed: #{Exception.message(error)}")}
  catch
    :exit, _reason -> {:error, EhKsef.Error.new(:validation, "the UPO could not be parsed")}
  end

  @doc """
  Like `parse/1`, but raises `EhKsef.Error` instead of returning a tuple.

  Use it where a malformed UPO is a programming error rather than an expected
  outcome — in tests, or on a document you have already validated.

  ## Examples

      iex> xml = ~s(<Potwierdzenie><NumerReferencyjnySesji>20260901-SO-ABC</NumerReferencyjnySesji></Potwierdzenie>)
      iex> EhKsef.UPO.parse!(xml).reference_number
      "20260901-SO-ABC"
  """
  @spec parse!(binary()) :: t()
  def parse!(xml) do
    case parse(xml) do
      {:ok, upo} -> upo
      {:error, error} -> raise error
    end
  end

  @doc """
  Returns the KSeF numbers a UPO confirms.

  ## Examples

      iex> xml = ~s(<Potwierdzenie><Dokument><NumerKSeFDokumentu>5265877635-20260901-01ABCDEF1234-7A</NumerKSeFDokumentu></Dokument></Potwierdzenie>)
      iex> {:ok, upo} = EhKsef.UPO.parse(xml)
      iex> EhKsef.UPO.ksef_numbers(upo)
      ["5265877635-20260901-01ABCDEF1234-7A"]
  """
  @spec ksef_numbers(t()) :: [EhKsef.Types.ksef_number()]
  def ksef_numbers(%__MODULE__{entries: entries}),
    do: entries |> Enum.map(& &1.ksef_number) |> Enum.reject(&is_nil/1)

  @doc """
  Whether the UPO confirms a particular invoice.

  ## Examples

      iex> xml = ~s(<Potwierdzenie><Dokument><NumerKSeFDokumentu>5265877635-20260901-01ABCDEF1234-7A</NumerKSeFDokumentu></Dokument></Potwierdzenie>)
      iex> {:ok, upo} = EhKsef.UPO.parse(xml)
      iex> EhKsef.UPO.confirms?(upo, "5265877635-20260901-01ABCDEF1234-7A")
      true
      iex> EhKsef.UPO.confirms?(upo, "5265877635-20260901-999999999999-00")
      false
  """
  @spec confirms?(t(), EhKsef.Types.ksef_number()) :: boolean()
  def confirms?(%__MODULE__{} = upo, ksef_number),
    do: ksef_number in ksef_numbers(upo)

  # --- Private --------------------------------------------------------------

  @spec entries(term()) :: [entry()]
  defp entries(document) do
    document
    |> xpath(~x"//*[local-name()='Dokument']"l)
    |> Enum.map(fn node ->
      %{
        ksef_number: node_text(node, "NumerKSeFDokumentu"),
        invoice_number: node_text(node, "NumerFaktury"),
        invoice_hash: node_text(node, "SkrotDokumentu"),
        seller_nip: node_text(node, "NipSprzedawcy"),
        issue_date: EhKsef.Util.parse_date(node_text(node, "DataWystawieniaFaktury")),
        submitted_at: EhKsef.Util.parse_datetime(node_text(node, "DataPrzeslaniaDokumentu")),
        acceptance_date: EhKsef.Util.parse_datetime(node_text(node, "DataNadaniaNumeruKSeF"))
      }
    end)
  end

  # As in `EhKsef.Invoice.Parser`: SweetXml's `s` modifier concatenates every match,
  # so each lookup selects a list and takes its head.
  @spec first([String.t()]) :: String.t()
  defp first([value | _rest]), do: value
  defp first(_none), do: ""

  @spec text(term(), String.t()) :: String.t()
  defp text(document, element),
    do: first(xpath(document, ~x"//*[local-name()='#{element}']/text()"ls))

  @spec node_text(term(), String.t()) :: String.t() | nil
  defp node_text(node, element),
    do: presence(first(xpath(node, ~x".//*[local-name()='#{element}']/text()"ls)))

  @spec presence(String.t()) :: String.t() | nil
  defp presence(""), do: nil
  defp presence(value), do: value
end
