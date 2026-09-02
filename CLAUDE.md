# CLAUDE.md

`eh_ksef` is a **published Hex library** — an Elixir client for KSeF, Poland's national
e-invoicing system (API v2). Its users are other people's billing systems, where a
silent failure means a missing invoice, an unrecoverable encryption key, or a tax
document that cannot be proven to exist.

That sets the bar for every change:

1. **The public API is a contract.** Breaking it costs every caller a migration. Get
   names and shapes right before release, not after.
2. **Silence is the worst failure.** An error that looks like "no results" or "success"
   is worse than a crash. Prefer a loud, typed failure at the earliest point.
3. **The docs are the product.** A caller cannot read the Ministry's API for us. If a
   function's behaviour needs explaining, it is explained in its `@doc`.
4. **Nothing is assumed — it is tested.** Including the properties that are awkward to
   test (crypto correctness, secret redaction, doc coverage).

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the contributor-facing version of the
workflow. This file is what to know before touching the code.

## Commands

```bash
mix precommit          # the gate: compile --warnings-as-errors, unused deps, format, credo --strict, test
mix test               # offline only: unit, property and doctests. Never needs network or credentials
mix test.integration   # adds end-to-end tests against the real KSeF TEST environment
mix test --cover       # coverage floor is 85%, enforced
mix docs               # must build cleanly; CI checks it
mix dialyzer           # strict flags, incl. :unmatched_returns and :extra_return
mix eh_ksef.check_endpoints   # diffs implemented endpoints against priv/openapi/ksef-v2.json
```

Run `mix precommit` before claiming a change is done. It is exactly what CI runs.

## Hard rules — the build fails otherwise

- **Every public module has a `@moduledoc`; every exported function has a `@doc` *and*
  a `@spec`.** Enforced by [test/docs_test.exs](test/docs_test.exs) as a test, not a
  lint. To make a module internal, mark it `@moduledoc false` — an explicit, reviewable
  choice, never an oversight.
- **No compiler warnings.** `warnings_as_errors: true` in [mix.exs](mix.exs).
- **`mix format` is authoritative.** 98 columns. Do not hand-format around it.
- **`mix credo --strict` passes.** Config in [.credo.exs](.credo.exs); adjust a check
  there with a comment saying why, rather than sprinkling inline disables.
- **Coverage ≥ 85%.**
- **Secrets never appear in `inspect/2`.** Any struct holding a private key, token or
  AES key needs a `defimpl Inspect` that redacts it, plus a case in
  [test/eh_ksef/redaction_test.exs](test/eh_ksef/redaction_test.exs). This is a security
  property.
- **The library never writes to the caller's logs.** No `Logger` in `lib/` except
  `EhKsef.Session.Server` (a process the caller opted into) and
  `EhKsef.Telemetry.attach_default_logger/1`. Everything else is `:telemetry`.

## API design rules

- **`EhKsef.Config` is the first argument of every function.** No global state, no
  application env for anything a caller might vary. Two configs for two environments
  must work side by side in one VM.
  - One documented exception: `config :eh_ksef, fa_schema: path`, read by
    `EhKsef.Invoice.Builder.validate/2`. That function talks to no server and takes no
    config, so there is nowhere else to hang a path, and the XSD is a deployment
    resource rather than a per-request choice. `schema:` per call always wins. Do not
    generalize this to anything that reaches the network.
- **Return `{:ok, value}` or `{:error, %EhKsef.Error{}}`.** Never a bare `:error`, a
  string reason, or a raw HTTP response. `EhKsef.Error.kind` is what callers match on —
  add a kind rather than overloading `:api`.
- **Public returns are structs, not raw maps.** A response gets a struct with a
  `from_api/1` that tolerates absent fields, because KSeF's payloads vary by state.
  Never leak string-keyed API JSON into the public API: it freezes the wire format into
  our contract.
- **Atoms in, wire strings out.** Callers pass `:fa3`, `:subject2`, `:permanent_storage`;
  translation to `"FA"`, `"Subject2"`, `"PermanentStorage"` happens at the boundary.
  Never `String.to_atom/1` on anything from the network — decode to a known atom or
  `{:unknown, string}`.
- **Validate options locally with `NimbleOptions`.** A mistyped filter should be an
  immediate, readable error, not an HTTP 400 with a Polish description. Pair
  `new/1` (raises) with `new_safe/1` (returns a tuple).
- **A `!` variant only where the non-bang exists**, and only for pure or local work.
- **Accept either a struct or its reference number** where an async operation is
  identified — `status/3`, `close/3`. Callers should not have to keep the struct.
- **Never generate a secret and drop it, and never ask for it twice.** A key the
  caller will need later travels *on the struct it belongs to* —
  `EhKsef.Sending.Package`, `EhKsef.Invoices.Export` — not as a separate argument the
  caller has to keep in step. Both shapes were bugs: one lost the key, the other let
  it disagree with the key the server was told about, and both failed silently and
  late. An API whose default path loses the key is a data-loss API, however well
  documented.
- **Protocol constants live in `EhKsef.Limits`** with a source link. No magic numbers
  in call sites.
- **New I/O edges are behaviours** with a working default named in `EhKsef.Config`, so
  they can be replaced by a mock, an HSM, or the caller's own storage.

## Testing rules

- `use EhKsef.Case, async: true` — gives a `:test` config wired to `Req.Test`, plus
  `stub_json/2`, `stub_raw/2`, `stub_with/1`. See
  [test/support/eh_ksef_case.ex](test/support/eh_ksef_case.ex).
- **Assert on what was *sent*, not only on what came back.** Use `stub_with/1` to check
  the path, method, headers and body. A wrong request that a stub happily answers is
  the bug this library is most likely to ship.
- **Doctests for pure functions**, and they must be real examples a caller could run.
- **Cross-verify cryptography against an independent implementation** — XAdES against
  `xmlsec1`, CSRs against OpenSSL. A self-check shares its bugs with what it checks.
  Skip loudly when the tool is absent; never silently.
- **Mox for behaviours** (`EhKsef.HTTP.Mock`, `EhKsef.RateLimiter.Mock` in
  [test/test_helper.exs](test/test_helper.exs)); `Req.Test` for HTTP shape.
- **Nothing in the default `mix test` run touches the network.** Network tests are
  `@tag :integration`, excluded by default, and must work with no credentials — KSeF
  TEST accepts self-signed certificates, so the suite mints its own identity.
- Test the failure paths: truncation, a mid-stream error, a corrupt download, an
  expired token, an HTML interstitial. Those are why this library exists.

## Documentation rules

- **`README.md` is the hexdocs landing page** (`docs: [main: "readme"]`). Every badge,
  link and package name in it must be correct and current.
- **Every function that calls KSeF cites its endpoint** in the `@doc`, with a link to
  the Ministry's docs, and names the permission it requires.
- **Explain *why*, not *what*.** The most valuable comments here record KSeF behaving
  surprisingly, placed where the code works around it.
- **Document the traps in prose, then remove them in code.** A documented footgun is
  still a footgun; the doc is the fallback, not the fix.
- Keep in sync with any change to the public surface: [CHANGELOG.md](CHANGELOG.md), the
  coverage table in the README, the relevant file in `guides/`, and
  `groups_for_modules` in [mix.exs](mix.exs) — a new public module that matches no group
  lands unsorted at the bottom of the hexdocs sidebar.

## Elixir conventions in this codebase

- Pattern-match struct types in the head: `def f(%EhKsef.Config{} = config, ...)`.
  It documents intent and turns a transposed argument into a `FunctionClauseError`
  instead of an HTTP 400.
- `with` for the happy path; no nested `case`. Let the `{:error, _}` fall through.
- Pipelines start from a plain value, not a function call.
- Named types from `EhKsef.Types` in specs, never a bare `String.t()` — a NIP and a
  KSeF number are different types so that swapping them is a Dialyzer error.
- `Decimal` for money. Never a float: a builder that accepts a float amount is how a
  penny goes missing.
- Lazy `Stream` for paging. A stream that ends quietly on error is indistinguishable
  from "no more results", so **raise** mid-stream instead.
- Two-segment module names (`Req.Test`, `Plug.Conn`) stay fully qualified.

## Domain gotchas

- **Two different things are called a session.** `EhKsef.Session` is the
  *authentication* session — the token pair. `EhKsef.Sending.Session` is a *sending*
  session, opened to submit invoices and closed to produce the UPO. They are unrelated,
  and nearly every function in `EhKsef.Sending` takes both, so neither gets the bare
  alias there. `EhKsef.Auth.list_sessions/3` lists the first kind; `EhKsef.Sending.list/3`
  the second.
- **`:test` is shared between integrators** and accepts self-signed certificates. Never
  put real taxpayer data there. Only `:prod` issues invoices with legal force.
- **KSeF answers HTTP 200 with an in-body failure status** on `GET /auth/{ref}`. The
  real outcome is `status.code`.
- **The gov.pl edge (Incapsula) sometimes returns HTML** where JSON is expected. That is
  a production failure mode with its own `Error.kind`, not a parse bug.
- **Retries apply only to `idempotent?: true` requests.** Authentication, token redeem
  and token refresh consume single-use state — retrying one destroys a live session.
- **A sending session must be closed explicitly.** The UPO — the legal proof of issue —
  is only generated on close, and an abandoned session counts against the per-context
  cap until it expires.
- **Acceptance is not validation.** `send_invoice` returning `{:ok, _}` means KSeF took
  the document; validation is asynchronous and can reject it minutes later.
- **`:permanent_storage` is the only monotonic date.** Any incremental sync keyed on
  `:issue` or `:invoicing` silently misses late arrivals.
- **`Config.request_url/2` adds the `/v2` prefix.** Pass paths as the Ministry writes
  them, with a leading slash and no version.

## Adding an endpoint

1. Check the shape against [priv/openapi/ksef-v2.json](priv/openapi/ksef-v2.json), the
   authoritative copy.
2. Add a response struct with a tolerant `from_api/1`.
3. Add the function with its `@doc` (endpoint link + required permission) and `@spec`.
4. Test against a `Req.Test` stub, asserting on the request as well as the response.
5. Update the README coverage table and `CHANGELOG.md`.
6. `mix eh_ksef.check_endpoints` to confirm the table is honest.
