defmodule EhKsef.Invoice.Builder do
  @moduledoc """
  Builds FA(3) XML for the common VAT invoice.

  ## Scope, stated plainly

  FA(3) has hundreds of elements covering advance payments, corrections, margin
  schemes, attachments, transport documents, split payment, and much else. This
  builder covers the **ordinary domestic VAT invoice**: header, both parties, line
  items, the VAT summary, and payment terms. That is the case most integrations
  need and the case most easily got wrong by hand.

  For anything beyond it, generate the XML yourself and pass it to
  `EhKsef.Sending.send_invoice/5`, which takes any well-formed document. The library
  never requires you to go through this builder.

  ## Validate before sending

  KSeF validates against the XSD *after* accepting the document, so a schema error
  surfaces minutes later as a rejected invoice rather than as a failed request.
  `validate/2` checks locally first, against an FA XSD you point it at:

      {:ok, xml} = EhKsef.Invoice.Builder.build(opts)
      :ok = EhKsef.Invoice.Builder.validate(xml, schema: "priv/schemas/FA3.xsd")

  The schema is deliberately **not** bundled. It is a ~450 KB government file on its
  own release cycle, and pinning a copy here would ship a stale schema to anyone who
  upgrades this package without changing their invoices. Take it from the
  [Ministry of Finance repository](https://github.com/CIRFMF/ksef-docs/tree/main/faktury/schemy/FA)
  and either pass the path or set it once:

      config :eh_ksef, fa_schema: "priv/schemas/schemat_FA(3)_v1-0E.xsd"

  `validate/2` takes any document, not only what this builder produced — which is
  the point, since the paragraph above tells you to hand-write anything unusual.

  ## Example

      {:ok, xml} =
        EhKsef.Invoice.Builder.build(
          number: "FV/2026/09/001",
          issue_date: ~D[2026-09-01],
          seller: [nip: "5265877635", name: "Acme sp. z o.o.",
                   address: [country: "PL", line1: "ul. Prosta 51", line2: "00-838 Warszawa"]],
          buyer: [nip: "1234567890", name: "Klient S.A.",
                  address: [country: "PL", line1: "ul. Długa 1", line2: "31-147 Kraków"]],
          lines: [
            [description: "Usługi programistyczne", unit: "godz.", quantity: "10",
             unit_price: "100.00", net_amount: "1000.00", vat_rate: "23"]
          ],
          due_date: ~D[2026-09-15]
        )

      {:ok, submitted} = EhKsef.Sending.send_invoice(config, session, sending, xml)

  Amounts are accepted as strings or `Decimal` and written verbatim, so the exact
  figures you intend are the ones sent. Floats are rejected — rounding an invoice
  total through a float is how a penny goes missing.

  ## Reference

    * [FA(3) schema](https://github.com/CIRFMF/ksef-api/blob/main/faktury/schemy/FA/schemat_FA(3)_v1-0E.xsd)
  """

  @namespace "http://crd.gov.pl/wzor/2025/06/25/13775/"

  @line_schema [
    description: [type: :string, required: true, doc: "`P_7` — what was supplied."],
    unit: [type: :string, doc: "`P_8A` — unit of measure."],
    quantity: [type: {:or, [:string, {:struct, Decimal}]}, doc: "`P_8B`."],
    unit_price: [type: {:or, [:string, {:struct, Decimal}]}, doc: "`P_9A` — net unit price."],
    net_amount: [
      type: {:or, [:string, {:struct, Decimal}]},
      required: true,
      doc: "`P_11` — net line total."
    ],
    vat_rate: [
      type: {:or, [:string, {:struct, Decimal}]},
      required: true,
      doc: ~S(`P_12` — a percentage, or a code such as `zw`, `np` or `oo`.)
    ]
  ]

  @address_schema [
    country: [type: :string, default: "PL", doc: "ISO 3166-1 alpha-2 code."],
    line1: [type: :string, required: true, doc: "`AdresL1` — street and number."],
    line2: [type: :string, doc: "`AdresL2` — postal code and town."]
  ]

  @party_schema [
    nip: [type: :string, doc: "Ten-digit NIP."],
    name: [type: :string, required: true, doc: "Registered name."],
    address: [type: :keyword_list, keys: @address_schema, doc: "Postal address."]
  ]

  # Per the FA(3) schema, `Podmiot1` requires `DaneIdentyfikacyjne` *and* `Adres`;
  # omitting the address yields XML that passes every local check and is then
  # rejected by KSeF with status 450, "Błąd weryfikacji semantyki dokumentu
  # faktury".
  @seller_schema Keyword.update!(@party_schema, :address, fn address ->
                   Keyword.merge(address,
                     required: true,
                     doc: "Postal address. Required: FA(3) mandates `Adres` on `Podmiot1`."
                   )
                 end)

  # `Podmiot2` is the other way round: its `Adres` is optional (art. 106e ust. 5
  # pkt 3), but `JST` and `GV` are mandatory flags with no schema default. Both
  # take "1" for yes and "2" for no, and this builder defaults them to "2" — the
  # ordinary case — so callers do not have to know they exist.
  @buyer_schema @party_schema ++
                  [
                    jst: [
                      type: {:in, [1, 2, "1", "2"]},
                      default: 2,
                      doc:
                        "`JST` — `1` if the invoice concerns a subordinate local-government " <>
                          "unit, `2` otherwise. Required by FA(3)."
                    ],
                    vat_group: [
                      type: {:in, [1, 2, "1", "2"]},
                      default: 2,
                      doc:
                        "`GV` — `1` if the buyer is a VAT-group member, `2` otherwise. " <>
                          "Required by FA(3)."
                    ]
                  ]

  # `Adnotacje` is mandatory in FA(3) and every one of its eight children is
  # required. They are statutory flags — cash accounting, self-billing, reverse
  # charge, split payment, exemption, new means of transport, the simplified
  # triangular procedure, and the margin scheme — where "2" (or the `…N` marker)
  # means "does not apply". The defaults here describe an ordinary domestic VAT
  # invoice, so callers who have none of these situations need not think about them.
  @flag_type {:in, [1, 2, "1", "2"]}

  @annotations_schema [
    cash_accounting: [
      type: @flag_type,
      default: 2,
      doc: "`P_16` — metoda kasowa. `1` if the cash accounting scheme applies."
    ],
    self_billing: [
      type: @flag_type,
      default: 2,
      doc: "`P_17` — samofakturowanie. `1` if the buyer issued this invoice."
    ],
    reverse_charge: [
      type: @flag_type,
      default: 2,
      doc: "`P_18` — odwrotne obciążenie."
    ],
    split_payment: [
      type: @flag_type,
      default: 2,
      doc: "`P_18A` — mechanizm podzielonej płatności."
    ],
    exemption: [
      type: {:or, [:string, :integer]},
      doc:
        "`P_19` — the legal basis for a VAT exemption. Omit it and `P_19N` is " <>
          "emitted instead, marking that no exemption applies."
    ],
    simplified_procedure: [
      type: @flag_type,
      default: 2,
      doc: "`P_23` — procedura uproszczona (transakcja trójstronna)."
    ],
    margin_scheme: [
      type: {:or, [:string, :integer]},
      doc:
        "`P_PMarzy` — the margin scheme in use under art. 119 or 120. Omit it and " <>
          "`P_PMarzyN` is emitted instead."
    ]
  ]

  @amount_type {:or, [:string, :integer, {:struct, Decimal}]}

  @vat_summary_schema [
    rate: [
      type: {:or, [:string, :integer, {:struct, Decimal}]},
      required: true,
      doc: ~S(A percentage, or a code such as `zw`, `np` or `oo`.)
    ],
    net: [type: @amount_type, required: true, doc: "Net total for the rate."],
    vat: [type: @amount_type, doc: "VAT total for the rate. Omitted outside the VAT system."]
  ]

  @schema [
    number: [type: :string, required: true, doc: "`P_2` — the invoice number."],
    issue_date: [type: {:struct, Date}, required: true, doc: "`P_1` — the issue date."],
    sales_date: [type: {:struct, Date}, doc: "`P_6` — the date of supply, if different."],
    currency: [type: :string, default: "PLN", doc: "`KodWaluty` — ISO 4217."],
    seller: [type: :keyword_list, keys: @seller_schema, required: true, doc: "`Podmiot1`."],
    buyer: [type: :keyword_list, keys: @buyer_schema, required: true, doc: "`Podmiot2`."],
    annotations: [
      type: :keyword_list,
      keys: @annotations_schema,
      default: [],
      doc: "`Adnotacje` — the mandatory statutory flags. See the table above."
    ],
    lines: [
      type: {:list, {:keyword_list, @line_schema}},
      required: true,
      doc: "Line items, written as `FaWiersz` elements."
    ],
    vat_summary: [
      type: {:list, {:keyword_list, @vat_summary_schema}},
      doc:
        ~S(Net and VAT totals per rate, as `[rate: "23", net: "1000.00", vat: "230.00"]`. ) <>
          "Derived from the lines when omitted."
    ],
    gross_amount: [
      type: {:or, [:string, {:struct, Decimal}]},
      doc: "`P_15`. Derived from the VAT summary when omitted."
    ],
    due_date: [type: {:struct, Date}, doc: "Payment due date."],
    iban: [type: :string, doc: "Account for payment."],
    order_number: [type: :string, doc: "`NrZamowienia` — your purchase-order reference."],
    created_at: [
      type: {:struct, DateTime},
      doc: "`DataWytworzeniaFa`. Defaults to now, in UTC."
    ]
  ]

  # Only a numeric rate contributes to a VAT total; "zw", "np" and "oo" are not
  # zero-rated, they are outside the rate system entirely.
  @non_numeric_rates ~w[zw np oo]

  @doc """
  Builds an FA(3) invoice document.

  ## Options

  #{NimbleOptions.docs(@schema)}

  ## Examples

      iex> {:ok, xml} = EhKsef.Invoice.Builder.build(
      ...>   number: "FV/1",
      ...>   issue_date: ~D[2026-09-01],
      ...>   seller: [nip: "5265877635", name: "Acme", address: [line1: "ul. Prosta 51"]],
      ...>   buyer: [nip: "1234567890", name: "Klient", address: [line1: "ul. Długa 1"]],
      ...>   lines: [[description: "Usługa", net_amount: "1000.00", vat_rate: "23"]],
      ...>   created_at: ~U[2026-09-01 10:00:00Z]
      ...> )
      iex> xml =~ "<P_2>FV/1</P_2>"
      true
      iex> xml =~ "<P_15>1230.00</P_15>"
      true

  The result round-trips through the parser:

      iex> {:ok, xml} = EhKsef.Invoice.Builder.build(
      ...>   number: "FV/1",
      ...>   issue_date: ~D[2026-09-01],
      ...>   seller: [nip: "5265877635", name: "Acme", address: [line1: "ul. Prosta 51"]],
      ...>   buyer: [nip: "1234567890", name: "Klient", address: [line1: "ul. Długa 1"]],
      ...>   lines: [[description: "Usługa", net_amount: "1000.00", vat_rate: "23"]]
      ...> )
      iex> {:ok, invoice} = EhKsef.Invoice.Parser.parse(xml)
      iex> {invoice.number, Decimal.to_string(invoice.gross_amount)}
      {"FV/1", "1230.00"}
  """
  @spec build(keyword()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def build(opts) do
    with {:ok, validated} <- validate_options(opts) do
      {:ok, render(validated)}
    end
  end

  @doc """
  Like `build/1`, but raises on invalid options.

  ## Examples

      iex> xml = EhKsef.Invoice.Builder.build!(
      ...>   number: "FV/1",
      ...>   issue_date: ~D[2026-09-01],
      ...>   seller: [name: "Acme", address: [line1: "ul. Prosta 51"]],
      ...>   buyer: [name: "Klient", address: [line1: "ul. Długa 1"]],
      ...>   lines: [[description: "Usługa", net_amount: "100.00", vat_rate: "23"]]
      ...> )
      iex> xml =~ "<Faktura"
      true
  """
  @spec build!(keyword()) :: binary()
  def build!(opts) do
    case build(opts) do
      {:ok, xml} -> xml
      {:error, error} -> raise error
    end
  end

  @doc """
  Returns the option schema, for reuse and documentation.

  ## Examples

      iex> EhKsef.Invoice.Builder.schema()[:number][:required]
      true
  """
  @spec schema() :: NimbleOptions.schema()
  def schema, do: @schema

  @doc """
  Validates a document against an FA XSD.

  Returns `:ok`, or an error saying where the document is wrong.

  This catches the class of mistake that is otherwise invisible until KSeF has
  already accepted the document: FA's content models are `xs:sequence`, so
  elements in the wrong order are rejected minutes later as status 450, "błąd
  weryfikacji semantyki dokumentu faktury".

  ## What an error looks like

  Every complaint is reported in one format — `"<path>: <problem>"`, with the path
  from the document root, so the location is always the first thing on the line:

      Faktura/Fa/P_2: missing mandatory element
      Faktura/Fa/Nowe: unexpected element, not allowed at this position
      Faktura/Naglowek: missing mandatory element

  `:message` carries the first complaint, plus a count when there are more.
  `:details` carries all of them, in the `%{code:, description:, details:}` shape
  KSeF's own multi-error responses use — so the handler that already renders a
  rejected invoice renders a failed local check too, without a second code path.

  One exception, stated rather than papered over: `:xmerl_xsd` reports no location
  for a **type** failure, so those read as the problem alone —
  `invalid date: "wczoraj"`. Inventing a path for them would be worse than
  admitting there is none.

  ## Options

    * `:schema` — path to the FA XSD. Defaults to the `:fa_schema` key of the
      `:eh_ksef` application environment.

  With no schema there is nothing to check against, and that is reported as
  `kind: :unsupported`. Returning a bare `:ok` would be worse than not offering the
  function at all: it reads as "this document is fine" when it means "nothing
  looked at it".

  A file that is not a usable schema — the wrong path, a truncated download, an
  HTML error page saved as `.xsd` — is reported the same way. Note that OTP's
  scanner writes its own `[error]` report to the log when it meets one; that comes
  from `:xmerl`, not from this library, and it cannot be suppressed through
  `:xmerl_xsd`.

  ## Cost, and why the schema is not cached

  The XSD is compiled on every call. That is not an oversight left for later: a
  compiled `:xmerl_xsd` schema lives in an ETS table owned by the process that
  compiled it, so a cached copy — in `:persistent_term`, in an Agent, anywhere the
  owner can outlive the caller — starts reporting violations that are not in the
  document once that process exits. It fails *dirty*, as a confident wrong answer
  rather than as an error, which is the worst way for a validator to fail.

  If the compile cost matters at your volume, keep the schema in a process that
  lives at least as long as the validating does — compile there, validate there —
  rather than passing a compiled state between processes.

  ## Examples

      {:ok, xml} = EhKsef.Invoice.Builder.build(number: "FV/1", issue_date: ~D[2026-09-01], ...)
      :ok = EhKsef.Invoice.Builder.validate(xml, schema: "priv/schemas/FA3.xsd")

  A document with nothing to validate it against is an error, not a pass:

      iex> {:error, error} = EhKsef.Invoice.Builder.validate(~s(<Faktura/>))
      iex> error.kind
      :unsupported
  """
  @spec validate(binary(), keyword()) :: :ok | {:error, EhKsef.Error.t()}
  def validate(xml, opts \\ []) when is_binary(xml) do
    with {:ok, path} <- schema_path(opts),
         {:ok, state} <- compile_schema(path),
         {:ok, element} <- parse_document(xml) do
      check(element, state)
    end
  end

  # --- Validation -----------------------------------------------------------

  @spec schema_path(keyword()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp schema_path(opts) do
    case Keyword.get(opts, :schema) || Application.get_env(:eh_ksef, :fa_schema) do
      path when is_binary(path) ->
        if File.regular?(path) do
          {:ok, path}
        else
          {:error, EhKsef.Error.new(:unsupported, "FA schema not found at #{path}")}
        end

      nil ->
        {:error,
         EhKsef.Error.new(
           :unsupported,
           "no FA schema to validate against; pass `schema: path` or set " <>
             "`config :eh_ksef, fa_schema: path`"
         )}
    end
  end

  # Compiled here, used here, discarded here. See the note in the `validate/2`
  # docs: a compiled schema is bound to the ETS table of the process that built
  # it, and reusing one elsewhere reports violations the document does not have.
  @spec compile_schema(String.t()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp compile_schema(path) do
    case :xmerl_xsd.process_schema(String.to_charlist(path)) do
      {:ok, state} ->
        {:ok, state}

      {:error, reason} ->
        {:error, schema_compile_error(path, describe(reason))}
    end
  rescue
    error ->
      {:error, schema_compile_error(path, message(error))}
  catch
    # `:xmerl_xsd.process_schema/1` does not confine itself to `{:error, _}`: a
    # file that is not a schema exits with `{:error, _}`, and one that is not XML
    # exits with `{:fatal, _}` from the scanner underneath. Pointing `:fa_schema`
    # at the wrong path, a truncated download, or an HTML error page saved as
    # `.xsd` all land here, and none of them should take down the caller.
    :exit, reason ->
      {:error, schema_compile_error(path, describe(reason))}
  end

  @spec schema_compile_error(String.t(), String.t()) :: EhKsef.Error.t()
  defp schema_compile_error(path, problem) do
    EhKsef.Error.new(
      :unsupported,
      "FA schema at #{path} could not be compiled: #{problem}"
    )
  end

  @spec parse_document(binary()) :: {:ok, tuple()} | {:error, EhKsef.Error.t()}
  defp parse_document(xml) do
    {:ok, xml |> String.to_charlist() |> EhKsef.XML.scan!()}
  rescue
    error ->
      {:error, EhKsef.Error.new(:validation, "document could not be parsed: #{message(error)}")}
  catch
    :exit, _reason ->
      {:error, EhKsef.Error.new(:validation, "document is not well-formed XML")}
  end

  @spec check(tuple(), term()) :: :ok | {:error, EhKsef.Error.t()}
  defp check(element, state) do
    case :xmerl_xsd.validate(element, state, fetch_fun: &refuse_schema/2) do
      {:error, reasons} -> {:error, schema_error(reasons)}
      {_validated, _global_state} -> :ok
    end
  rescue
    error ->
      {:error,
       EhKsef.Error.new(:validation, "document could not be validated: #{message(error)}")}
  catch
    :exit, _reason ->
      {:error, EhKsef.Error.new(:validation, "document could not be validated")}
  end

  # A document can name schemas of its own in `xsi:schemaLocation`, and `:xmerl_xsd` reads
  # them where the caller's schema leaves an element open. The caller's schema alone counts.
  @spec refuse_schema(term(), term()) :: no_return()
  defp refuse_schema(_location, _state),
    do: raise(ArgumentError, "it names a schema of its own, which is not read")

  @spec schema_error(term()) :: EhKsef.Error.t()
  defp schema_error(reasons) do
    described = reasons |> List.wrap() |> Enum.map(&describe/1)
    details = Enum.map(described, &%{code: nil, description: &1, details: []})

    message =
      case described do
        [only] ->
          "document does not match the FA schema: #{only}"

        [first | rest] ->
          "document does not match the FA schema: #{first} (and #{length(rest)} more)"

        [] ->
          "document does not match the FA schema"
      end

    EhKsef.Error.new(:validation, message, details: details)
  end

  # Field positions in xmerl's records, from `xmerl/include/xmerl.hrl`:
  #   xmlElement: {name, expanded_name, nsinfo, namespace, parents, pos, ...}
  @xml_element_name 1
  @xml_element_parents 5

  # Every complaint is rendered in one format, `"<path>: <problem>"`, with the path
  # built from the document root — so "where" is always the first thing on the
  # line and two different failures read the same way.
  #
  # `:xmerl_xsd` itself is not uniform: it reports failures in half a dozen shapes,
  # some embedding whole xmerl element records, some carrying an ancestor chain,
  # and type failures carrying no location at all. Each known shape is reduced to a
  # path and a problem; an unrecognized one falls back to its own tag rather than
  # its contents, because inspecting a record verbatim puts a page of unreadable
  # output in the middle of an error message.
  @spec describe(term()) :: String.t()
  defp describe(reason) do
    case fault(reason) do
      {nil, problem} -> problem
      {path, problem} -> "#{path}: #{problem}"
    end
  end

  @spec fault(term()) :: {String.t() | nil, String.t()}
  defp fault({path, :xmerl_xsd, reason}) do
    # The wrapper's path is a fallback: an inner reason that knows its own
    # position knows it more precisely.
    case fault(reason) do
      {nil, problem} -> {location(path), problem}
      located -> located
    end
  end

  defp fault({:missing_mandatory_elements, elements}),
    do: {element_path(elements), "missing mandatory element"}

  defp fault({:unexpected_rest, elements}),
    do: {element_path(elements), "unexpected element, not allowed at this position"}

  defp fault({:element_not_in_schema, [name | _rest]}) when is_atom(name),
    do: {to_string(name), "element is not declared in the schema"}

  defp fault({:type, kind, value}) when is_atom(kind),
    do: {nil, "#{humanize(kind)}: #{inspect(to_string(value))}"}

  defp fault(reason) when is_tuple(reason) and tuple_size(reason) > 0 do
    case elem(reason, 0) do
      tag when is_atom(tag) -> {nil, humanize(tag)}
      _other -> {nil, inspect(reason, limit: 3, printable_limit: 120)}
    end
  end

  defp fault(reason), do: {nil, inspect(reason, limit: 3, printable_limit: 120)}

  @spec humanize(atom()) :: String.t()
  defp humanize(tag), do: tag |> Atom.to_string() |> String.replace("_", " ")

  # xmerl reports the document root as an empty path; "" as a location would read
  # as a missing value rather than as the root itself.
  @spec location(term()) :: String.t() | nil
  defp location([]), do: nil
  defp location(path) when is_list(path), do: to_string(path)
  defp location(_path), do: nil

  @spec element_path(term()) :: String.t() | nil
  defp element_path(elements), do: elements |> List.wrap() |> Enum.find_value(&element_location/1)

  @spec element_location(term()) :: String.t() | nil
  defp element_location({:element, {{name, parents, _namespace}, _occurs}}),
    do: join_path(parents, name)

  defp element_location(record) when is_tuple(record) and elem(record, 0) == :xmlElement do
    parents = Enum.map(elem(record, @xml_element_parents), fn {name, _index} -> name end)

    join_path(parents, elem(record, @xml_element_name))
  end

  defp element_location(_other), do: nil

  # The ancestor chain is innermost-first, and an inline `complexType` appears in
  # it as `:anonymous` — a schema artefact with no counterpart in the document, so
  # it is dropped rather than shown to someone reading their own invoice.
  @spec join_path([atom()], atom()) :: String.t()
  defp join_path(parents, name) do
    parents
    |> Enum.reverse()
    |> Enum.reject(&(&1 == :anonymous))
    |> Enum.concat([name])
    |> Enum.map_join("/", &to_string/1)
  end

  @spec message(Exception.t()) :: String.t()
  defp message(error), do: Exception.message(error)

  # --- Rendering ------------------------------------------------------------

  @spec validate_options(keyword()) :: {:ok, keyword()} | {:error, EhKsef.Error.t()}
  defp validate_options(opts) do
    case NimbleOptions.validate(opts, @schema) do
      {:ok, validated} ->
        {:ok, validated}

      {:error, %NimbleOptions.ValidationError{} = error} ->
        {:error, EhKsef.Error.new(:validation, Exception.message(error))}
    end
  end

  @spec render(keyword()) :: binary()
  defp render(opts) do
    lines = Keyword.fetch!(opts, :lines)
    summary = Keyword.get(opts, :vat_summary) || derive_summary(lines)
    gross = Keyword.get(opts, :gross_amount) || derive_gross(summary)
    created_at = Keyword.get(opts, :created_at, DateTime.utc_now())

    IO.iodata_to_binary([
      ~s(<?xml version="1.0" encoding="UTF-8"?>),
      ~s(<Faktura xmlns="#{@namespace}">),
      header(created_at),
      party("Podmiot1", Keyword.fetch!(opts, :seller)),
      party("Podmiot2", Keyword.fetch!(opts, :buyer)),
      "<Fa>",
      element("KodWaluty", Keyword.fetch!(opts, :currency)),
      element("P_1", Date.to_iso8601(Keyword.fetch!(opts, :issue_date))),
      element("P_2", Keyword.fetch!(opts, :number)),
      optional_element("P_6", opts |> Keyword.get(:sales_date) |> optional_date()),
      vat_summary(summary),
      element("P_15", amount(gross)),
      annotations(Keyword.get(opts, :annotations, [])),
      element("RodzajFaktury", "VAT"),
      optional_element("NrZamowienia", Keyword.get(opts, :order_number)),
      Enum.map(Enum.with_index(lines, 1), &line/1),
      payment(opts),
      "</Fa>",
      "</Faktura>"
    ])
  end

  # Order matters: the FA(3) sequence is P_16, P_17, P_18, P_18A, Zwolnienie,
  # NoweSrodkiTransportu, P_23, PMarzy, and each of the three complex children is
  # a choice between the positive case and an "N" marker meaning "not applicable".
  @spec annotations(keyword()) :: [iodata()]
  defp annotations(opts) do
    [
      "<Adnotacje>",
      element("P_16", flag(opts, :cash_accounting)),
      element("P_17", flag(opts, :self_billing)),
      element("P_18", flag(opts, :reverse_charge)),
      element("P_18A", flag(opts, :split_payment)),
      choice_block("Zwolnienie", "P_19", "P_19N", Keyword.get(opts, :exemption)),
      # A new means of transport needs a whole sub-tree of its own; this builder
      # covers the ordinary case and marks it as not applicable.
      "<NoweSrodkiTransportu><P_22N>1</P_22N></NoweSrodkiTransportu>",
      element("P_23", flag(opts, :simplified_procedure)),
      choice_block("PMarzy", "P_PMarzy", "P_PMarzyN", Keyword.get(opts, :margin_scheme)),
      "</Adnotacje>"
    ]
  end

  @spec flag(keyword(), atom()) :: String.t()
  defp flag(opts, key), do: opts |> Keyword.get(key, 2) |> to_string()

  @spec choice_block(String.t(), String.t(), String.t(), term()) :: [iodata()]
  defp choice_block(wrapper, _present, absent, nil),
    do: ["<", wrapper, ">", "<", absent, ">1</", absent, ">", "</", wrapper, ">"]

  defp choice_block(wrapper, present, _absent, value),
    do: ["<", wrapper, ">", element(present, to_string(value)), "</", wrapper, ">"]

  @spec header(DateTime.t()) :: [iodata()]
  defp header(created_at) do
    [
      "<Naglowek>",
      ~s|<KodFormularza kodSystemowy="FA (3)" wersjaSchemy="1-0E">FA</KodFormularza>|,
      "<WariantFormularza>3</WariantFormularza>",
      element(
        "DataWytworzeniaFa",
        created_at |> DateTime.truncate(:second) |> DateTime.to_iso8601()
      ),
      "<SystemInfo>eh_ksef</SystemInfo>",
      "</Naglowek>"
    ]
  end

  @spec party(String.t(), keyword()) :: [iodata()]
  defp party(element_name, party) do
    [
      "<",
      element_name,
      ">",
      "<DaneIdentyfikacyjne>",
      optional_element("NIP", Keyword.get(party, :nip)),
      element("Nazwa", Keyword.fetch!(party, :name)),
      "</DaneIdentyfikacyjne>",
      address(Keyword.get(party, :address)),
      buyer_flags(element_name, party),
      "</",
      element_name,
      ">"
    ]
  end

  # `JST` and `GV` are mandatory on `Podmiot2` and must not appear on `Podmiot1`.
  @spec buyer_flags(String.t(), keyword()) :: [iodata()]
  defp buyer_flags("Podmiot2", party) do
    [
      element("JST", to_string(Keyword.get(party, :jst, 2))),
      element("GV", to_string(Keyword.get(party, :vat_group, 2)))
    ]
  end

  defp buyer_flags(_element_name, _party), do: []

  @spec address(keyword() | nil) :: [iodata()]
  defp address(nil), do: []

  defp address(address) do
    [
      "<Adres>",
      element("KodKraju", Keyword.get(address, :country, "PL")),
      element("AdresL1", Keyword.fetch!(address, :line1)),
      optional_element("AdresL2", Keyword.get(address, :line2)),
      "</Adres>"
    ]
  end

  # The VAT summary maps rates to their FA field pair: net in P_13_*, VAT in P_14_*.
  @rate_fields %{
    "23" => {"P_13_1", "P_14_1"},
    "22" => {"P_13_1", "P_14_1"},
    "8" => {"P_13_2", "P_14_2"},
    "7" => {"P_13_2", "P_14_2"},
    "5" => {"P_13_3", "P_14_3"},
    "0" => {"P_13_6_1", nil},
    "zw" => {"P_13_7", nil},
    "np" => {"P_13_8", nil},
    "oo" => {"P_13_10", nil}
  }

  # The order FA(3) declares these elements in. They are an `xs:sequence`, so the
  # order matters, and sorting the names as strings puts P_13_10 before P_13_2.
  @field_order ~w[P_13_1 P_13_2 P_13_3 P_13_6_1 P_13_7 P_13_8 P_13_10]

  # Entries are grouped by the FA field pair they land in, not by rate, because
  # several rates share a field — 22% and 23% both report through P_13_1/P_14_1.
  # Emitting one element per rate produced two `<P_13_1>` elements, which is not
  # valid FA(3) and KSeF rejects it.
  @spec vat_summary([keyword()]) :: [iodata()]
  defp vat_summary(summary) do
    summary
    |> Enum.group_by(&fields_for(&1[:rate]))
    |> Enum.sort_by(fn {{net_field, _vat_field}, _entries} ->
      Enum.find_index(@field_order, &(&1 == net_field)) || length(@field_order)
    end)
    |> Enum.map(fn {{net_field, vat_field}, entries} ->
      [
        element(net_field, amount(sum_entries(entries, :net))),
        optional_element(vat_field, optional_amount(sum_optional_entries(entries, :vat)))
      ]
    end)
  end

  # An unmapped rate still has to be reported somewhere, and the standard-rate
  # field is the least wrong choice; callers with unusual rates should pass an
  # explicit `:vat_summary`.
  @spec fields_for(term()) :: {String.t(), String.t() | nil}
  defp fields_for(rate),
    do: Map.get(@rate_fields, to_string(rate), {"P_13_1", "P_14_1"})

  @spec sum_entries([keyword()], atom()) :: Decimal.t()
  defp sum_entries(entries, key) do
    Enum.reduce(entries, Decimal.new(0), fn entry, total ->
      Decimal.add(total, to_decimal(Keyword.fetch!(entry, key)))
    end)
  end

  # Returns nil when no entry carries a value, so a rate outside the VAT system
  # reports no VAT rather than a spurious zero.
  @spec sum_optional_entries([keyword()], atom()) :: Decimal.t() | nil
  defp sum_optional_entries(entries, key) do
    entries
    |> Enum.map(&optional_decimal(Keyword.get(&1, key)))
    |> Enum.reject(&is_nil/1)
    |> case do
      [] -> nil
      values -> Enum.reduce(values, Decimal.new(0), &Decimal.add/2)
    end
  end

  @spec line({keyword(), pos_integer()}) :: [iodata()]
  defp line({item, index}) do
    [
      "<FaWiersz>",
      element("NrWierszaFa", Integer.to_string(index)),
      element("P_7", Keyword.fetch!(item, :description)),
      optional_element("P_8A", Keyword.get(item, :unit)),
      optional_element("P_8B", optional_amount(Keyword.get(item, :quantity))),
      optional_element("P_9A", optional_amount(Keyword.get(item, :unit_price))),
      element("P_11", amount(Keyword.fetch!(item, :net_amount))),
      element("P_12", to_string(Keyword.fetch!(item, :vat_rate))),
      "</FaWiersz>"
    ]
  end

  @spec payment(keyword()) :: [iodata()]
  defp payment(opts) do
    due_date = Keyword.get(opts, :due_date)
    iban = Keyword.get(opts, :iban)

    if is_nil(due_date) and is_nil(iban) do
      []
    else
      [
        "<Platnosc>",
        if(due_date,
          do: [
            "<TerminPlatnosci>",
            element("Termin", Date.to_iso8601(due_date)),
            "</TerminPlatnosci>"
          ],
          else: []
        ),
        if(iban,
          do: ["<RachunekBankowy>", element("NrRB", iban), "</RachunekBankowy>"],
          else: []
        ),
        "</Platnosc>"
      ]
    end
  end

  # --- Derivation -----------------------------------------------------------

  @spec derive_summary([keyword()]) :: [keyword()]
  defp derive_summary(lines) do
    lines
    |> Enum.group_by(&(&1 |> Keyword.fetch!(:vat_rate) |> to_string()))
    |> Enum.map(fn {rate, grouped} ->
      net =
        grouped
        |> Enum.map(&(&1 |> Keyword.fetch!(:net_amount) |> to_decimal()))
        |> Enum.reduce(Decimal.new(0), &Decimal.add/2)

      [rate: rate, net: net, vat: vat_for(rate, net)]
    end)
    |> Enum.sort_by(& &1[:rate])
  end

  @spec vat_for(String.t(), Decimal.t()) :: Decimal.t() | nil
  defp vat_for(rate, net) do
    if rate in @non_numeric_rates do
      nil
    else
      case Decimal.parse(rate) do
        {percentage, _rest} ->
          net
          |> Decimal.mult(percentage)
          |> Decimal.div(100)
          |> Decimal.round(2)

        :error ->
          nil
      end
    end
  end

  @spec derive_gross([keyword()]) :: Decimal.t()
  defp derive_gross(summary) do
    Enum.reduce(summary, Decimal.new(0), fn entry, total ->
      net = entry |> Keyword.fetch!(:net) |> to_decimal()
      vat = entry |> Keyword.get(:vat) |> optional_decimal() || Decimal.new(0)

      total |> Decimal.add(net) |> Decimal.add(vat)
    end)
  end

  # --- Values ---------------------------------------------------------------

  # Floats are refused rather than coerced: rounding an invoice total through a
  # float is how a penny goes missing between the sender and the tax authority.
  @spec to_decimal(term()) :: Decimal.t()
  defp to_decimal(%Decimal{} = value), do: value
  defp to_decimal(value) when is_integer(value), do: Decimal.new(value)

  defp to_decimal(value) when is_binary(value) do
    case Decimal.parse(value) do
      {decimal, _rest} -> decimal
      :error -> raise EhKsef.Error.new(:validation, "#{inspect(value)} is not a valid amount")
    end
  end

  defp to_decimal(value),
    do:
      raise(
        EhKsef.Error.new(
          :validation,
          "amounts must be a string, integer or Decimal, never a float; got #{inspect(value)}"
        )
      )

  @spec optional_decimal(term()) :: Decimal.t() | nil
  defp optional_decimal(nil), do: nil
  defp optional_decimal(value), do: to_decimal(value)

  @spec amount(term()) :: String.t()
  defp amount(%Decimal{} = value), do: Decimal.to_string(value, :normal)
  defp amount(value) when is_binary(value), do: value
  defp amount(value), do: value |> to_decimal() |> Decimal.to_string(:normal)

  @spec optional_amount(term()) :: String.t() | nil
  defp optional_amount(nil), do: nil
  defp optional_amount(value), do: amount(value)

  @spec optional_date(Date.t() | nil) :: String.t() | nil
  defp optional_date(nil), do: nil
  defp optional_date(date), do: Date.to_iso8601(date)

  # --- XML ------------------------------------------------------------------

  @spec element(String.t(), String.t()) :: [iodata()]
  defp element(name, value), do: ["<", name, ">", escape(value), "</", name, ">"]

  @spec optional_element(String.t() | nil, String.t() | nil) :: [iodata()]
  defp optional_element(nil, _value), do: []
  defp optional_element(_name, nil), do: []
  defp optional_element(name, value), do: element(name, value)

  @spec escape(String.t()) :: String.t()
  defp escape(value) do
    value
    |> to_string()
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
  end
end
