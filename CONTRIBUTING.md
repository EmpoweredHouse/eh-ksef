# Contributing

Bug reports, questions and pull requests are all welcome.

## Getting set up

```bash
mix deps.get
mix test
```

Nothing in the default test run touches the network, so no credentials are needed.

Two optional tools improve what the suite can check, and are skipped (loudly) when
absent:

| Tool | Used for | Install |
| --- | --- | --- |
| `xmlsec1` | Independently verifying our XAdES signatures | `brew install libxmlsec1` / `apt-get install xmlsec1` |
| `openssl` | Independently verifying our PKCS#10 requests | usually present |

### Browsing the service's own API

`.claude/launch.json` starts the headless service with the reference page turned on, so
`http://localhost:4000/docs` renders the contract this repository publishes. It fills in
a NIP and token only when you have not exported your own, so a real `KSEF_TOKEN` in your
shell still wins:

```bash
KSEF_SERVER_DOCS=true KSEF_SERVER_API_KEY=dev-key KSEF_NIP=5265877635 \
  KSEF_TOKEN=dev-token mix eh_ksef.server
```

The placeholders are enough for `/docs`, `/openapi.json` and `/healthz`, which need no
KSeF session. The `/v1/*` routes answer 503 until the credentials are real.

## Before opening a pull request

```bash
mix precommit
```

That runs what CI runs: compile with warnings as errors, an unused-dependency check,
formatting, Credo, and the test suite.

## What the test suite enforces

- **Documentation.** `test/docs_test.exs` fails the build if any module lacks a
  `@moduledoc`, or any exported function lacks a `@doc` or a `@spec`. For a client
  library wrapping a foreign API, the docs are as much the product as the code.
- **Coverage.** `mix test --cover` holds a floor of 85%.
- **Redaction.** Every struct holding a credential must keep it out of `inspect/2`.
- **Cross-verification.** Our XAdES signatures are checked with `xmlsec1` and our CSRs
  with OpenSSL, because a self-check shares its bugs with the thing it is checking.

## Testing against KSeF

Integration tests are tagged and excluded by default:

```bash
KSEF_NIP=... KSEF_TOKEN=... mix test --include integration
```

They run against the TEST environment. Note that TEST accepts self-signed certificates,
so its data is **shared between integrators** — use random NIPs and no real data. It is
also maintained daily between 16:00 and 18:00 Polish time.

## Conventions

- Follow `mix format`; the formatter is authoritative.
- Every public function needs a `@doc`, a `@spec`, and — where the call is pure — a
  doctest.
- Cite the KSeF endpoint a function calls, with a link, in its `@doc`.
- Protocol constants belong in `EhKsef.Limits`, with a source link, not inline.
- Explain *why* in comments, not *what*. If KSeF behaves surprisingly, say so where the
  code works around it — those comments are the most valuable ones here.

## Adding an endpoint

1. Check the shape against `priv/openapi/ksef-v2.json`, which is the authoritative copy.
   `EhKsef.OpenAPI.fetch/2` gives you the endpoint's summary, its documentation link and
   its published rate limits without reading the JSON yourself.
2. Add a struct for the response if it has one, with a `from_api/1` that tolerates
   absent fields — KSeF's responses vary by state.
3. Add the function, its `@doc` with the endpoint link, and its `@spec`. Take the link
   from `EhKsef.OpenAPI.docs_url/2` rather than typing it — a test asserts every
   hand-written link matches one the table derives.
4. Test it against a `Req.Test` stub, asserting on what was *sent* as well as what came
   back.
5. Update the coverage table in the README.

## Updating the KSeF description

Replace `priv/openapi/ksef-v2.json` by hand — never fetch it in CI, because a silent
upstream change should not become a silent behaviour change — then run `mix eh_ksef.gen`
and read the diff. Renamed operations, changed rate limits and new endpoints all show up
there. `mix eh_ksef.check_endpoints` reports anything newly added as not implemented.

The headless service's own description is separate: `mix eh_ksef.openapi` regenerates
`priv/openapi/eh-ksef-server.json`. Both have a `--check` mode, and CI runs both.

## Reporting a security issue

Please email the maintainers rather than opening a public issue.
