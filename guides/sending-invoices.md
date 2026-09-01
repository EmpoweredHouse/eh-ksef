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
{:ok, sending} = KSeF.Sessions.open_online(config, session, form_code: :fa3)

for xml <- invoices do
  {:ok, submitted} = KSeF.Sessions.send_invoice(config, session, sending, xml)
end

:ok = KSeF.Sessions.close(config, session, sending)
{:ok, info} = KSeF.Sessions.await(config, session, sending)
```

Invoices are AES-encrypted before they leave your machine, with the key sealed for the
Ministry of Finance. The library computes the four hashes and sizes KSeF verifies.

**Close explicitly.** The UPO is only generated on close, and an abandoned session
counts against the per-context limit until it expires.

## Acceptance is not validation

`send_invoice/5` returning `{:ok, _}` means KSeF accepted the document *for
processing*. Validation happens asynchronously and can reject it minutes later.

```elixir
{:ok, statuses} = KSeF.Sessions.invoices(config, session, sending)

Enum.each(statuses, fn status ->
  cond do
    KSeF.Sessions.InvoiceStatus.accepted?(status) -> mark_issued(status.ksef_number)
    KSeF.Sessions.InvoiceStatus.rejected?(status) -> mark_failed(status.errors)
    true -> :still_processing
  end
end)
```

A session can finish successfully while some of its invoices are rejected — check
`info.failed_invoice_count`, and `invoices/4` with `failed_only: true` for the details.

## UPO

The UPO is the legal proof an invoice was issued.

```elixir
{:ok, xml} = KSeF.Sessions.invoice_upo(config, session, sending, submitted.reference_number)
{:ok, upo} = KSeF.UPO.parse(xml)
```

Store the **XML**. Its signature is what makes it evidence; the parsed struct is a
convenience for indexing and display, and proves nothing.

The collective session UPO covers everything the session accepted:

```elixir
{:ok, xml} = KSeF.Sessions.session_upo(config, session, sending, hd(info.upo_reference_numbers))
```

## Batch

```elixir
archive = build_zip(invoice_xmls)
parts = KSeF.Sessions.split_package(config, archive)

{:ok, sending} = KSeF.Sessions.open_batch(config, session, archive, parts)

for {request, part} <- Enum.zip(sending.upload_requests, parts) do
  :ok = KSeF.Sessions.upload_part(config, request, part.content)
end

:ok = KSeF.Sessions.close_batch(config, session, sending)
{:ok, info} = KSeF.Sessions.await(config, session, sending)
```

The package and every part are declared up front — size and hash — and KSeF returns a
presigned URL per part. Those URLs and their headers are used verbatim, because the
signature covers them. Parts are capped at 50 MB.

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
KSeF.Sessions.send_invoice(config, session, sending, xml,
  offline_mode: true,
  hash_of_corrected_invoice: previous_hash
)
```
