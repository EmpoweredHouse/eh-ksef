# Fetching invoices

## Choosing an approach

| | `query_metadata/4` | `stream_metadata/4` | `export/4` |
| --- | --- | --- | --- |
| Returns | one page | a lazy stream | an encrypted package |
| Includes XML | no | no | yes |
| Best for | a UI page | a full sync | bulk retrieval |

Metadata is cheap and enough to decide what you want; fetch the XML only for invoices
you actually need, or export many at once.

`:subject_type` says how you relate to the invoices: `:buyer` for your purchases,
`:seller` for your sales. KSeF's own `:subject2` and `:subject1` mean the same and are
still accepted. Dates accept a `Date` as well as a `DateTime` — `date_to: ~D[2026-08-31]`
covers the whole of the 31st, not midnight at its start.

## Incremental sync

Filter on `:permanent_storage`. It is the only date that moves monotonically forward.
An invoice issued last week can reach KSeF today, so a cursor over `:issue` or
`:invoicing` will step past late arrivals without ever noticing.

```elixir
def sync(config, session, cursor) do
  config
  |> EhKsef.Invoices.stream_metadata(
       session,
       [subject_type: :buyer, date_from: cursor, date_type: :permanent_storage],
       stop_at_hwm: true
     )
  |> Enum.reduce(cursor, fn metadata, latest ->
    store(metadata)
    max_date(latest, metadata.permanent_storage_date)
  end)
end
```

`stop_at_hwm: true` stops at the high-water mark KSeF reports — the point up to which
permanent-storage dates are settled. Reading past it risks missing invoices still
being assigned a date.

### What the stream handles

- **`hasMore`** — advance the page offset.
- **`isTruncated`** — KSeF's hard cap of 10 000 records per filter set. Paging cannot
  reach the rest; the date range is re-anchored to the newest record seen and the
  offset reset.
- **Wide ranges** — KSeF rejects anything past ~3 months, so longer spans are walked
  in windows.
- **Monotonicity** — the cursor never moves backwards, so an out-of-order record
  cannot send it into a loop.
- **The access token's life** — it lasts minutes, and KSeF's request limits (20 metadata
  pages and 64 invoice downloads an hour) stretch a first sync to hours. The stream, and
  `get/3`, refresh the token with the session's refresh token when it is about to
  expire, and once after a 401, so the read does not end as a refused credential. The
  refreshed token stays inside the stream; the session you hold is unchanged.

Duplicates are still possible across a re-anchor, since the range boundary is
inclusive. Deduplicate on `:ksef_number` if it matters.

### Errors mid-stream

`stream_metadata/4` **raises** on an API failure rather than ending quietly. There is
no error channel in `Enumerable`, and a silent stop looks exactly like "no more
invoices" — the one failure mode a sync must not have.

A 401 or 403 raised from the stream has survived a refresh, or the refresh itself was
refused: that session is finished, and `EhKsef.Error.reauth_required?/1` is true.
Authenticate again.

```elixir
try do
  Enum.each(stream, &store/1)
rescue
  error in EhKsef.Error -> {:error, error}
end
```

## Exports

```elixir
{:ok, export} = EhKsef.Invoices.export(config, session, filters)
{:ok, ready} = EhKsef.Invoices.await_export(config, session, export, timeout: 600_000)
{:ok, package} = EhKsef.Invoices.download_export(config, ready)
```

**KSeF does not store your key**, and the package is undecryptable without it — with
no recovery, and no error until you try. So the key rides on the export itself, as
`export.encryption`, whether you supplied it or it was generated for you, and
`download_export/3` reads it from there. There is no second copy to keep in step, and
no way to start an export whose key you never received.

Persist `export.encryption` if the download happens in another process or a later run.
It is a live secret, and is redacted from `inspect/2`.

An export stops at 10 000 invoices or 1 GB compressed. When it does,
`package.truncated?` is true and the next export should be anchored at
`EhKsef.Invoices.Export.resume_from/2`:

```elixir
def export_all(config, session, filters, acc \\ []) do
  {:ok, export} = EhKsef.Invoices.export(config, session, filters)
  {:ok, ready} = EhKsef.Invoices.await_export(config, session, export)
  {:ok, package} = EhKsef.Invoices.download_export(config, ready)

  acc = [package.invoices | acc]

  case EhKsef.Invoices.Export.resume_from(ready, :permanent_storage) do
    nil -> Enum.reverse(acc)
    from -> export_all(config, session, EhKsef.Invoices.Query.put_range(filters, from, nil), acc)
  end
end
```

At most 10 exports may run concurrently per context.

## Parsing

```elixir
{:ok, invoice} = EhKsef.Invoice.Parser.parse(xml, ksef_number: ksef_number)
```

Amounts are `Decimal`. A few things about FA worth knowing:

- **There is no single net field.** FA splits net across thirteen optional `P_13_*`
  buckets by VAT treatment; `:net_amount` is their sum, and `nil` when none are
  present. `nil` and `0.00` mean different things on an invoice.
- **VAT is derived** as gross minus net, because FA reports it per rate.
- **A non-numeric rate is not a zero rate.** `"zw"` (exempt), `"np"` (not subject) and
  `"oo"` (reverse charge) leave `:vat_rate` `nil`, with the literal in `:vat_rate_code`.
- **A line is priced net or gross.** A retailer may price lines gross (art. 106e(7)–(8) of
  the VAT Act): such a line has `:gross_unit_price` and `:gross_amount`, and its net pair is
  usually `nil`. Each is read as written; neither is derived from the other.
- **Payment as of issue.** `payment.status` is `:paid`, `:partially_paid` or `nil`, and `nil`
  means the invoice says nothing, not that it is unpaid: FA has no mark for unpaid. A partial
  payment's amounts are not carried; they are in `:raw_xml`.
- **Addresses are two free-text lines**, so street, code and city are recovered
  heuristically. Foreign addresses usually keep only `:line1` and `:line2`.

The original XML is kept in `:raw_xml`, so anything the struct does not carry is still
reachable with `SweetXml`.
