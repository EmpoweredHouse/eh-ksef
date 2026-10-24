# Permissions

A permission is what links *who is authenticating* to *whose books they are working
with*. Authentication establishes the first; `EhKsef.Context` names the second; KSeF
refuses the request unless a permission connects them. This guide is about finding out
which connections exist, and removing one.

See [Authentication](authentication.md) for the subject/context distinction itself.

## Three questions, three endpoints

| Function | Answers |
| --- | --- |
| `EhKsef.Permissions.query_personal_grants/4` | "What am I allowed to do, and for whom?" |
| `EhKsef.Permissions.query_entity_grants/4` | "Which organisations may act for this taxpayer?" |
| `EhKsef.Permissions.query_person_grants/4` | "Which people hold permissions here, or were granted them by me?" |

All three need `CredentialsRead` or `CredentialsManage`.

```elixir
{:ok, page} = EhKsef.Permissions.query_personal_grants(config, session, state: :active)

page
|> Enum.filter(&(&1.scope in [:invoice_read, :invoice_write]))
|> Enum.group_by(& &1.context.value)
```

## An empty page is often the right answer

Measured against the TEST environment: a subject authenticating into its **own** NIP
context holds no permission row at all. KSeF records only what has been *granted*; the
owner's own right is implicit, and none of the three queries can see it.

So a fresh integration that authenticates as a taxpayer and asks for its own
permissions gets `%Page{items: [], has_more?: false}`, and that is correct rather than a
sign of missing access. What `query_personal_grants/4` returns is the contexts *other
people* granted you — which, for an accounting bureau, is precisely the client list.

## The accounting-bureau chain

This is the case the read endpoints exist for, and the part that is easy to get wrong:
**it takes two grants, and the second one is refused unless the first was made
correctly.**

```
                  canDelegate: true
   Client  ──────────────────────────────▶  Bureau
           POST /permissions/entities/grants
                                              │
                                              │  POST /permissions/indirect/grants
                                              ▼
                                         Bureau's staff
```

1. **Client → bureau.** In the *client's* context,
   `POST /permissions/entities/grants` gives the bureau `InvoiceRead` and/or
   `InvoiceWrite`. Each permission carries a `canDelegate` flag.
2. **Bureau → its own staff.** In the *bureau's* context,
   `POST /permissions/indirect/grants` passes the right on. Either **general** — every
   client the bureau serves — or **selective**, naming one client.

A selective indirect grant is refused unless the client's grant in step 1 carried
`canDelegate`. So a bureau can be in a state where it can act for a client itself but
none of its employees can, and the only way to see that is
`query_entity_grants/4` in the client's context, reading `:can_delegate?`.

**The bureau itself needs only step 1.** Its company seal — a KSeF certificate whose
subject carries `organizationIdentifier=VATPL-<bureau NIP>` — authenticates directly in
a client's context once that client has granted the bureau's NIP `InvoiceRead` and/or
`InvoiceWrite`: build an `EhKsef.Credential.Certificate` from the seal with the
*client's* NIP and call `EhKsef.Auth.authenticate/2`. The
indirect grant in step 2 is needed only for the bureau's *people*. Verified against
production KSeF on 2026-10-23 with two real company seals.

```elixir
# In the client's context: who may act for us, and may they sub-delegate?
{:ok, page} = EhKsef.Permissions.query_entity_grants(config, client_session)

Enum.map(page, &{&1.context.value, &1.scope, &1.can_delegate?})
```

```elixir
# In the bureau's context: our own staff, and which clients they cover.
{:ok, page} =
  EhKsef.Permissions.query_person_grants(config, bureau_session,
    query_type: :granted_in_current_context
  )

Enum.map(page, fn grant ->
  %{
    who: EhKsef.Permissions.PersonDetails.full_name(grant.person_details),
    scope: grant.scope,
    covers: grant.target
  }
end)
```

**Granting is not yet wrapped by this library.** Both grant endpoints have to be called
directly, or clicked in the taxpayer portal — which is what usually happens anyway,
since step 1 is the client's action, not the integrator's.

## General and selective are both `:target`

`:target` on a grant received indirectly says which clients it covers:

| `:target` | Means |
| --- | --- |
| `%Identifier{type: :all_partners}` | **General** — every client of the delegating entity |
| `%Identifier{type: :nip, value: "…"}` | **Selective** — that one client |
| `nil` | Not an indirect grant at all |

`EhKsef.Permissions.Identifier.all_partners/0` is a type with no value, and that is
deliberately not the same as `nil`. Match on the struct:

```elixir
case grant.target do
  nil -> :direct
  %EhKsef.Permissions.Identifier{type: :all_partners} -> :every_client
  %EhKsef.Permissions.Identifier{type: :nip, value: nip} -> {:one_client, nip}
end
```

Passing it as a *filter* narrows a query to general grants:

```elixir
EhKsef.Permissions.query_personal_grants(config, session,
  target: EhKsef.Permissions.Identifier.all_partners()
)
```

## `:inactive` does not mean revoked

An indirect grant lies dormant until the delegating grant behind it exists, and becomes
`:active` on its own once it does — without being re-granted. A revoked permission is
not returned at all.

Treating `:inactive` as "access lost" would show an accountant as cut off from a client
they are about to be given. See `EhKsef.Permissions.State`.

## Which identifier types each field accepts

KSeF accepts a different subset at almost every field — a PESEL names an authorized
person but never a context — and rejects the rest with code 21405, which names no
parameter. `EhKsef.Permissions.Identifier` is one vocabulary of eight types, and each
query module checks its own subsets locally, so a wrong type is a readable error before
any request is made:

```elixir
EhKsef.Permissions.query_personal_grants(config, session,
  context: EhKsef.Permissions.Identifier.pesel("88102341294")
)
#=> {:error, %EhKsef.Error{kind: :validation,
#      message: "context accepts :nip, :internal_id, got :pesel"}}
```

The tables live in `EhKsef.Permissions.PersonalQuery`,
`EhKsef.Permissions.EntityQuery` and `EhKsef.Permissions.PersonQuery`.

## Paging

`pageOffset` counts **pages**, not records, and `pageSize` is between 10 and 100. This
library defaults to 100 rather than KSeF's own 10, so a bureau with a long client list
does not page through it ten at a time by accident.

There is no truncation signal here — unlike invoice queries, these endpoints have no
record cap to re-anchor around, so a loop that stops when `:has_more?` is false has
seen everything:

```elixir
defp all_grants(config, session, filters, offset \\ 0, acc \\ []) do
  {:ok, page} =
    EhKsef.Permissions.query_personal_grants(config, session, filters, page_offset: offset)

  acc = acc ++ page.items

  if page.has_more? do
    all_grants(config, session, filters, offset + 1, acc)
  else
    acc
  end
end
```

## Revoking

Revocation is **asynchronous**, and this is the part that produces bugs:

```elixir
{:ok, operation} = EhKsef.Permissions.revoke(config, session, grant.id)
# HTTP 202. The permission is still in force right now.

{:ok, settled} = EhKsef.Permissions.await_operation(config, session, operation)
# Now it is gone.
```

`EhKsef.Permissions.revoke/3` needs `CredentialsManage`, `VatUeManage` **or**
`SubunitManage` — any one of the three. It takes the `:id` a query returned; there is no
way to name a permission by its subject and scope, so read before revoking.

Unlike the queries, it is not retried on failure: a retry after a response that was
actually delivered would target a permission that no longer exists.

### The status code is in the body

`GET /permissions/operations/{referenceNumber}` answers **HTTP 200 whether the
operation succeeded or failed**. `EhKsef.Permissions.operation_status/3` interprets the
body's `status.code` for you and returns a failure as `{:error, %EhKsef.Error{}}`, so
you never see an `{:ok, _}` for a revocation that did not happen.

| Code | Meaning |
| --- | --- |
| 100 | Accepted, still processing |
| 200 | Succeeded |
| 400 | Failed |
| 410 | The identifiers given are inconsistent, or wrongly related |
| 420 | The credentials used lack the permission for this operation |
| 430 | The context does not have the required role |
| 440 | Not allowed for this combination of identifiers |
| 450 | Not allowed for this identifier or its type |
| 500 | Unknown error |
| 550 | Cancelled by KSeF internally — retry later |

### Two different 410s

The 410 in that table is **not** HTTP 410.

* **In the body**, 410 means the identifiers disagree. The fix is a different request.
* **As an HTTP status**, 410 means the operation record has expired — it lives for
  `EhKsef.Limits.permission_operation_retention_days/0` days — and surfaces as an error
  of kind `:gone`. It says nothing about whether the operation succeeded.

So poll to a settled state rather than storing a reference number to check next week:
after 30 days there is no way to find out how it went.

## Unknown values arrive as data

An enum value KSeF adds after this release decodes to `{:unknown, "TheNewThing"}`, never
to `nil` and never to a newly created atom. That applies to `:scope`, `:state` and every
identifier `:type`. It means a spelling drift shows up as a value you can log rather
than as a hole you cannot see:

```elixir
case grant.scope do
  :invoice_read -> :ok
  {:unknown, other} -> Logger.warning("KSeF sent an unfamiliar scope: #{other}")
end
```

## What is not covered yet

Of the nineteen `/permissions/*` endpoints, this library wraps five: the three queries
above, revocation, and operation status. Not yet wrapped: the seven grant endpoints,
`/permissions/query/entities/roles`, `/permissions/query/subordinate-entities/roles`,
`/permissions/query/subunits/grants`, `/permissions/query/authorizations/grants`,
`/permissions/query/eu-entities/grants`, `/permissions/attachments/status`, and
`DELETE /permissions/authorizations/grants/{permissionId}` — the separate revocation
endpoint for entity authorizations, which takes a different set of permissions.
