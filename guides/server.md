# Headless service

An optional JSON front end, so a system not written in Elixir can use KSeF without
reimplementing XAdES signing, the paging protocol and the export cipher.

The library is the product; this is a deployment convenience.

## One taxpayer per instance

The service is configured with **one** credential and acts in that context, keeping the
session fresh itself so callers never see authentication.

Multi-tenancy is deliberately out of scope: it needs a credential store, a tenant model
and an authorization policy, all of which belong to your application rather than to a
library's sidecar. Run one instance per taxpayer, or use the library directly.

## Running it

```bash
KSEF_ENVIRONMENT=test \
KSEF_NIP=5265877635 \
KSEF_TOKEN=... \
KSEF_SERVER_API_KEY=$(openssl rand -hex 32) \
mix eh_ksef.server
```

For production, configure the application and ship a release:

```elixir
# config/runtime.exs
config :eh_ksef, EhKsef.Server,
  enabled: true,
  port: String.to_integer(System.fetch_env!("PORT")),
  ip: {0, 0, 0, 0},
  api_key: System.fetch_env!("KSEF_SERVER_API_KEY"),
  environment: :prod,
  nip: System.fetch_env!("KSEF_NIP"),
  ksef_token: System.fetch_env!("KSEF_TOKEN")
```

For signature-based authentication — the only way to reach the certificate endpoints —
give `:key_pem` and `:certificate_pem` instead of `:ksef_token`.

## In a container

The [`Dockerfile`](https://github.com/EmpoweredHouse/eh-ksef/blob/main/Dockerfile) builds a release
of this service and nothing else;
the library itself needs no container. `config/runtime.exs` reads the same environment
variables the Mix task does, and the release binds to `0.0.0.0` because a container
that bound to the loopback address would be unreachable.

```bash
docker build -t eh_ksef .

docker run --rm -p 4000:4000 \
  -e KSEF_ENVIRONMENT=test \
  -e KSEF_NIP=5265877635 \
  -e KSEF_TOKEN=... \
  -e KSEF_SERVER_API_KEY=$(openssl rand -hex 32) \
  eh_ksef
```

| Variable | Meaning |
| --- | --- |
| `KSEF_ENVIRONMENT` | `test` (default), `demo` or `prod` |
| `KSEF_NIP` | the taxpayer to act for |
| `KSEF_TOKEN` | a KSeF token from the taxpayer portal |
| `KSEF_KEY_PEM` / `KSEF_CERT_PEM` | *paths inside the container* to a key and certificate, instead of a token |
| `KSEF_SERVER_API_KEY` | required; the service refuses to start without it |
| `KSEF_SERVER_PORT` | defaults to `4000` |
| `KSEF_SERVER_IP` | defaults to `0.0.0.0` in the image |

For certificate authentication, mount the key rather than baking it into an image:

```bash
docker run --rm -p 4000:4000 \
  -v "$PWD/secrets:/secrets:ro" \
  -e KSEF_KEY_PEM=/secrets/ksef.key \
  -e KSEF_CERT_PEM=/secrets/ksef.crt \
  -e KSEF_NIP=5265877635 \
  -e KSEF_SERVER_API_KEY=... \
  eh_ksef
```

The container runs as an unprivileged user, and its `HEALTHCHECK` polls `/healthz` —
which answers even while KSeF itself is unreachable, so it measures this service
rather than the Ministry's.

The service binds to `127.0.0.1` by default. It holds a live KSeF session and can issue
invoices in the taxpayer's name, so put it behind something that terminates TLS and
authenticates callers rather than exposing it directly.

## Routes

Every route except `/healthz`, `/openapi.json` and `/docs` requires
`Authorization: Bearer <api_key>`, compared in constant time. The service refuses to
start without an `:api_key`, so a deployment that forgets one fails loudly instead of
serving the taxpayer's session to anyone who can reach the port.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Liveness |
| `GET` | `/openapi.json` | This service's own contract |
| `GET` | `/docs` | A browsable reference, when enabled |
| `GET` | `/v1/status` | Current session context and expiry |
| `POST` | `/v1/invoices/query` | Search metadata |
| `GET` | `/v1/invoices/{ksef_number}` | Download one invoice as XML |
| `POST` | `/v1/invoices` | Issue one invoice |
| `POST` | `/v1/invoices/exports` | Start an export |
| `GET` | `/v1/invoices/exports/{reference}` | Export status |
| `GET` | `/v1/certificates` | List certificates |
| `GET` | `/v1/certificates/limits` | Certificate allowances |

## Issuing an invoice

The most useful route. It opens a session, encrypts and sends the invoice, and closes
the session — so a REST client does not have to orchestrate any of that.

```bash
curl -H "Authorization: Bearer $KSEF_SERVER_API_KEY" \
     -H "Content-Type: application/xml" \
     --data-binary @invoice.xml \
     "http://localhost:4000/v1/invoices?wait=true"
```

```json
{
  "session_reference_number": "20260901-SE-ABC",
  "invoice_reference_number": "20260901-EI-ABC",
  "ksef_number": "5265877635-20260901-01ABCDEF1234-7A",
  "status": "accepted",
  "errors": [],
  "upo": { "reference_number": "20260901-UP-ABC", "xml": "<Potwierdzenie>…</Potwierdzenie>" }
}
```

Without `?wait=true` it returns immediately with `"status": "pending"` and the
reference numbers to poll. Waiting can take minutes, so it is opt-in.

**Store the returned UPO XML.** It is the legal proof of issue.

## Searching

Field names are snake_case throughout — request and response alike — matching the
Elixir API rather than KSeF's camelCase. Enum *values* are taken in either spelling,
so `"permanent_storage"` and KSeF's `"PermanentStorage"` both work:

```bash
curl -H "Authorization: Bearer $KSEF_SERVER_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"subject_type":"subject2","date_range":{"date_type":"permanent_storage","from":"2026-08-01T00:00:00Z"}}' \
     http://localhost:4000/v1/invoices/query
```

Paging is `page_offset` and `page_size` in the same body; the response carries
`has_more`, `truncated` and `permanent_storage_hwm_date` alongside `invoices`.

Invalid filters are caught locally and returned as `400`, so a typo never costs a
request against KSeF.

## Generating a client

`GET /openapi.json` is a complete OpenAPI 3.1 description — every request and response
carries a schema, so a generator produces a typed client rather than methods that take
and return nothing:

```bash
openapi-generator generate -i http://localhost:4000/openapi.json -g typescript-fetch -o ./ksef
```

The same document is committed at `priv/openapi/eh-ksef-server.json`, so a client can be
generated without running the service, and a change to the contract shows up in a pull
request diff. `mix eh_ksef.openapi --check` fails if the two disagree, and CI runs it.

Field names are camelCase in both directions — the same spelling KSeF itself uses — and
amounts are decimal *strings* rather than JSON numbers, so money cannot be rounded by a
float somewhere in the client.

## Reading the docs in a browser

`GET /docs` renders the description as a reference page. It is off by default, because
the page is unauthenticated and lists every route the service has:

```bash
KSEF_SERVER_DOCS=true mix eh_ksef.server
```

`mix eh_ksef.server` and `config/runtime.exs` both build the server options from the
environment and replace `config :eh_ksef, EhKsef.Server` wholesale, so use the variable
rather than the config file when starting the service either of those ways. In a
container, pass `-e KSEF_SERVER_DOCS=true`. When you start `EhKsef.Server.Endpoint`
yourself, `docs: true` in its options does the same thing.

The renderer is served from the service itself rather than a CDN, so the page works on a
network with no outbound access and an operator's browser never talks to a third party.

## Validation

Requests are checked against the same description the service publishes, so a malformed
body is a `400` with an RFC 7807 document naming the field, before anything reaches KSeF:

```json
{
  "title": "validation",
  "status": 400,
  "detail": "dateRange.from is required",
  "errors": [{"code": null, "description": "dateRange.from is required"}]
}
```

Two consequences worth knowing:

  * `?formCode=` and `?wait=` now reject values outside the documented set. Previously an
    unrecognised `formCode` silently fell back to `FA(3)` — which meant issuing a legal
    document under a schema the caller had not asked for.
  * `pageSize` and `pageOffset` still accept a non-numeric string and fall back to the
    default, rather than failing a search over a typo.

## Errors

RFC 7807 Problem Details, the same format KSeF uses:

```json
{
  "title": "forbidden",
  "status": 403,
  "detail": "Brak uprawnień do kontekstu",
  "code": 21177,
  "trace_id": "0HN7A"
}
```

## Exports

`POST /v1/invoices/exports` returns the AES key alongside the reference:

```json
{
  "reference_number": "20260901-EX-ABC",
  "encryption": { "key": "…base64…", "iv": "…base64…", "public_key_id": "…" }
}
```

KSeF does not store the key, so returning it is the point of the endpoint — the package
cannot be decrypted without it. Treat it as a secret.
