# Sending invoices

## Interactive or batch

| | Interactive | Batch |
| --- | --- | --- |
| Invoices | one at a time | one archive |
| Best for | as they are issued | migrations, end-of-day runs |
| Lifetime | 12 hours | until closed |
| Upload | inline | to presigned URLs |

Opening an interactive session is cheap, and many can be open at once.

## Interactive

```elixir
{:ok, sending} = EhKsef.Sessions.open_online(config, session, form_code: :fa3)

for xml <- invoices do
  {:ok, submitted} = EhKsef.Sessions.send_invoice(config, session, sending, xml)
end

:ok = EhKsef.Sessions.close(config, session, sending)
{:ok, info} = EhKsef.Sessions.await(config, session, sending)
```

Invoices are AES-encrypted before they leave your machine, with the key sealed for the
Ministry of Finance. The library computes the four hashes and sizes KSeF verifies.

**Close explicitly.** The UPO is only generated on close, and an abandoned session
counts against the per-context limit until it expires.

## Acceptance is not validation

`send_invoice/5` returning `{:ok, _}` means KSeF accepted the document *for
processing*. Validation happens asynchronously and can reject it minutes later.

```elixir
{:ok, statuses} = EhKsef.Sessions.invoices(config, session, sending)

Enum.each(statuses, fn status ->
  cond do
    EhKsef.Sessions.InvoiceStatus.accepted?(status) -> mark_issued(status.ksef_number)
    EhKsef.Sessions.InvoiceStatus.rejected?(status) -> mark_failed(status.errors)
    true -> :still_processing
  end
end)
```

A session can finish successfully while some of its invoices are rejected — check
`info.failed_invoice_count`, and `invoices/4` with `failed_only: true` for the details.

## UPO

The UPO is the legal proof an invoice was issued.

```elixir
{:ok, xml} = EhKsef.Sessions.invoice_upo(config, session, sending, submitted.reference_number)
{:ok, upo} = EhKsef.UPO.parse(xml)
```

Store the **XML**. Its signature is what makes it evidence; the parsed struct is a
convenience for indexing and display, and proves nothing.

The collective session UPO covers everything the session accepted:

```elixir
{:ok, xml} = EhKsef.Sessions.session_upo(config, session, sending, hd(info.upo_reference_numbers))
```

## Batch

```elixir
archive = EhKsef.Sessions.build_archive(%{"FV-1.xml" => xml, "FV-2.xml" => other_xml})

# The key is needed before the session opens, because every part is encrypted
# before the package is declared.
{:ok, encryption} = EhKsef.Crypto.generate_encryption(config)
{:ok, parts} = EhKsef.Sessions.prepare_package(config, archive, encryption)

{:ok, sending} =
  EhKsef.Sessions.open_batch(config, session, archive, parts, encryption: encryption)

for {request, part} <- Enum.zip(sending.upload_requests, parts) do
  :ok = EhKsef.Sessions.upload_part(config, request, part.content)
end

:ok = EhKsef.Sessions.close_batch(config, session, sending)
{:ok, info} = EhKsef.Sessions.await(config, session, sending)
```

The package and every part are declared up front, and KSeF returns a presigned URL
per part. Those URLs, their method and their headers are replayed verbatim — the
signature covers them, so an added header breaks the upload.

**The two metadata sets describe different bytes**, which is the easiest thing to get
wrong here:

| Field | Describes |
| --- | --- |
| `batchFile.fileSize` / `fileHash` | the **plaintext** archive |
| `fileParts[].fileSize` / `fileHash` | each **encrypted** part, as uploaded |

So the archive is split first and each part encrypted separately — not encrypted whole
and then split, which would make the parts undecryptable on their own.
`prepare_package/4` does this and returns both sets; `open_batch/5` puts each where it
belongs. KSeF verifies the part hashes against what actually arrives.

Parts are capped at 100 MB measured **before** encryption
(`EhKsef.Limits.batch_part_max_bytes/0`); note this differs from the 50 MiB parts of an
invoice export, which are measured after encryption.

Once the session closes, `EhKsef.Sessions.invoices/4` returns a `EhKsef.Sessions.InvoiceStatus`
per invoice with its KSeF number, and `info.upo_reference_numbers` leads to the
collective UPO via `EhKsef.Sessions.session_upo/4`.

## Schemas

| Code | Accepted on |
| --- | --- |
| `:fa3` (default) | TEST, DEMO, PROD |
| `:fa2` | **TEST only** |
| `:fa_pef3`, `:fa_kor_pef3` | TEST, DEMO, PROD |
| `:fa_rr` | TEST, DEMO, PROD |

Sending FA(2) outside TEST fails at session open — a confusing place to discover a
schema problem — so `open_online/3` checks first and says so plainly.

## Offline mode and corrections

```elixir
EhKsef.Sessions.send_invoice(config, session, sending, xml,
  offline_mode: true,
  hash_of_corrected_invoice: previous_hash
)
```
