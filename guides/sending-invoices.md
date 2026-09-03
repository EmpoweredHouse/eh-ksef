# Sending invoices

## Interactive or batch

| | Interactive | Batch |
| --- | --- | --- |
| Invoices | one at a time | one archive |
| Best for | as they are issued | migrations, end-of-day runs |
| Lifetime | 12 hours | until closed |
| Upload | inline | to presigned URLs |

Opening an interactive session is cheap, and many can be open at once.

## The short way

```elixir
{:ok, result} = EhKsef.Sending.send_all(config, session, invoices, form_code: :fa3)
```

Opens an interactive session, submits every invoice, closes, waits for validation and
fetches the collective UPO. The session is closed even if a send or the wait fails, so
a failure does not leave a session holding a slot until it expires.

## Interactive, step by step

Reach for this when invoices are sent as they are issued rather than in one batch, or
when you need to interleave other work:

```elixir
{:ok, sending} = EhKsef.Sending.open_interactive(config, session, form_code: :fa3)

try do
  for xml <- invoices do
    {:ok, _submitted} = EhKsef.Sending.send_invoice(config, session, sending, xml)
  end
after
  # A failed send must still close the session; see "Close explicitly" below.
  EhKsef.Sending.close(config, session, sending)
end

{:ok, info} = EhKsef.Sending.await(config, session, sending)
```

`close/3` takes the session struct rather than a reference number, because the two
modes close at different endpoints and a reference alone cannot say which. If you
only stored the reference, rebuild the handle:

```elixir
:ok = EhKsef.Sending.close(config, session, EhKsef.Sending.Session.new(:interactive, reference))
```

Invoices are AES-encrypted before they leave your machine, with the key sealed for the
Ministry of Finance. The library computes the four hashes and sizes KSeF verifies.

**Close explicitly.** The UPO is only generated on close, and an abandoned session
counts against the per-context limit until it expires.

## Acceptance is not validation

`send_invoice/5` returning `{:ok, _}` means KSeF accepted the document *for
processing*. Validation happens asynchronously and can reject it minutes later.

Some of that wait is avoidable. KSeF checks the document against the FA XSD, and so can
you, before sending:

The XSD is not bundled — download it from the Ministry and point at your own copy:

```elixir
:ok = EhKsef.Invoice.Builder.validate(xml, schema: "priv/schemas/schemat_FA(3)_v1-0E.xsd")
```

A schema error caught here names the element — `Faktura/Fa/P_2: missing mandatory
element` — instead of arriving later as status 450, "błąd weryfikacji semantyki
dokumentu faktury". See `EhKsef.Invoice.Builder.validate/2` for where to get the file,
and for `config :eh_ksef, fa_schema:` if you would rather set the path once.
It does not replace the asynchronous check, which also applies rules no schema
expresses.

```elixir
{:ok, statuses} = EhKsef.Sending.invoices(config, session, sending)

Enum.each(statuses, fn status ->
  cond do
    EhKsef.Sending.InvoiceStatus.accepted?(status) -> mark_issued(status.ksef_number)
    EhKsef.Sending.InvoiceStatus.rejected?(status) -> mark_failed(status.errors)
    true -> :still_processing
  end
end)
```

A session can finish successfully while some of its invoices are rejected — check
`info.failed_invoice_count`, and `invoices/4` with `failed_only: true` for the details.

## UPO

The UPO is the legal proof an invoice was issued.

```elixir
{:ok, xml} = EhKsef.Sending.invoice_upo(config, session, sending, submitted.reference_number)
{:ok, upo} = EhKsef.UPO.parse(xml)
```

Store the **XML**. Its signature is what makes it evidence; the parsed struct is a
convenience for indexing and display, and proves nothing.

The collective session UPO covers everything the session accepted:

```elixir
{:ok, xml} = EhKsef.Sending.session_upo(config, session, sending, hd(info.upo_reference_numbers))
```

## Batch

```elixir
{:ok, package} =
  EhKsef.Sending.build_package(config, %{"FV-1.xml" => xml, "FV-2.xml" => other_xml})

{:ok, sending} = EhKsef.Sending.open_batch(config, session, package)

try do
  :ok = EhKsef.Sending.upload_parts(config, sending, package)
after
  # An upload that fails part-way still leaves an open session behind.
  EhKsef.Sending.close(config, session, sending)
end

{:ok, info} = EhKsef.Sending.await(config, session, sending)
```

The package and every part are declared up front, and KSeF returns a presigned URL
per part. Those URLs, their method and their headers are replayed verbatim — the
signature covers them, so an added header breaks the upload.

**The key travels with the package.** A batch encrypts its parts *before* the session
that declares the key exists, so the same key has to appear in two places. When those
were separate arguments, nothing stopped them differing: the upload was accepted —
part hashes describe the ciphertext and still matched — and the package then failed to
decrypt, minutes later, with an error pointing nowhere near the cause.
`EhKsef.Sending.Package` carries the key alongside the parts, so `open_batch/4` reads
one value and there is no second key to get wrong.

`upload_parts/3` pairs each upload request with its part **by ordinal**, not by list
position, for the same reason: two lists that merely happen to be in the same order
are one reordering away from uploading every part to the wrong URL.

**The two metadata sets describe different bytes**, which is the easiest thing to get
wrong here:

| Field | Describes |
| --- | --- |
| `batchFile.fileSize` / `fileHash` | the **plaintext** archive |
| `fileParts[].fileSize` / `fileHash` | each **encrypted** part, as uploaded |

So the archive is split first and each part encrypted separately — not encrypted whole
and then split, which would make the parts undecryptable on their own.
`prepare_package/3` does this and returns both sets; `open_batch/4` puts each where it
belongs. KSeF verifies the part hashes against what actually arrives.

Parts are capped at 100 MB measured **before** encryption
(`EhKsef.Limits.batch_part_max_bytes/0`); note this differs from the 50 MiB parts of an
invoice export, which are measured after encryption.

How many invoices a session accepts, and how large each may be, is set per context
rather than published once. `EhKsef.Limits.context/2` reports the caps actually in
force, separately for online and batch sessions:

```elixir
{:ok, limits} = EhKsef.Limits.context(config, session)
limits.batch_session.max_invoices
```

Worth reading before building a batch. KSeF rejects an oversized one with code 21405,
which names no field.

Once the session closes, `EhKsef.Sending.invoices/4` returns a `EhKsef.Sending.InvoiceStatus`
per invoice with its KSeF number, and `info.upo_reference_numbers` leads to the
collective UPO via `EhKsef.Sending.session_upo/4`.

## Schemas

| Code | Accepted on |
| --- | --- |
| `:fa3` (default) | TEST, DEMO, PROD |
| `:fa2` | **TEST only** |
| `:fa_pef3`, `:fa_kor_pef3` | TEST, DEMO, PROD |
| `:fa_rr` | TEST, DEMO, PROD |

Sending FA(2) outside TEST fails at session open — a confusing place to discover a
schema problem — so `open_interactive/3` checks first and says so plainly.

## Offline mode and corrections

```elixir
EhKsef.Sending.send_invoice(config, session, sending, xml,
  offline_mode: true,
  hash_of_corrected_invoice: previous_hash
)
```
