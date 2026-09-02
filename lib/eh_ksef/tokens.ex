defmodule EhKsef.Tokens do
  @moduledoc """
  Managing KSeF tokens: creating them, listing them, and revoking them.

  A KSeF token is a long-lived secret that authenticates to the API in place of a
  qualified signature. It carries a **fixed** set of permissions chosen at
  creation; changing them means creating a new token and revoking the old one.

  ## Two things to know before using this

  **The secret is returned exactly once.** `generate/3` is the only place it ever
  appears; `list/3` and `status/3` return metadata only. See
  `EhKsef.Tokens.Generated`.

  **Who may create a token is not what the documentation implies.** The Ministry's
  guide states that generating a token is possible "wyłącznie po jednorazowym
  uwierzytelnieniu się podpisem elektronicznym (XAdES)". Measured against the TEST
  environment, that is not enforced: a session authenticated *with a token* that
  carries `:credentials_manage` successfully created another token. Treat the
  signature requirement as the intended policy rather than a guarantee, and do not
  rely on it as a security boundary — if you issue a token with
  `:credentials_manage`, assume it can mint more.

  `EhKsef.Credential.Certificate` remains required for *certificate* management,
  which is enforced.

  ## Lifecycle

      generate/4  →  :pending  →  :active   →  revoke/3  →  :revoking  →  :revoked
                                 └ usable                                  └ never usable again
                        └ :failed (generation rejected)

  A fresh token is `:pending` and **will be rejected until KSeF activates it**, so
  wait before handing it out:

      {:ok, generated} =
        EhKsef.Tokens.generate(config, session,
          permissions: [:invoice_read, :invoice_write],
          description: "Nightly invoice sync"
        )

      {:ok, token} = EhKsef.Tokens.await(config, session, generated)
      true = EhKsef.Tokens.Token.usable?(token)

      # Store `generated.token` now — it cannot be read back.
      credential = EhKsef.Tokens.Generated.to_credential(generated, nip: nip)

  ## Context

  Tokens may only be created for a `Nip` or `InternalId` context, which is the
  context of the session that creates them — there is no way to mint a token for
  someone else.

  ## Reference

    * [Zarządzanie tokenami KSeF](https://github.com/CIRFMF/ksef-api/blob/main/tokeny-ksef.md)
    * [Tokeny KSeF](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Tokeny-KSeF)
  """

  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.Session
  alias EhKsef.Tokens.{Generated, Token, TokenList}

  @default_poll_interval 2_000
  @default_timeout 60_000

  @doc """
  Creates a token, returning its secret value for the only time.

  Calls `POST /tokens`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Tokeny-KSeF/paths/~1tokens/post)).

  The Ministry's guide says this requires signature authentication, but that is
  not enforced in practice — see the module documentation.

  ## Options

    * `:permissions` (required) — a non-empty list of `t:EhKsef.Tokens.Token.permission/0`.
      Fixed for the token's life.
    * `:description` (required) — free text identifying the token later. It is the
      only way to tell two tokens apart in `list/2`, so make it specific.

  The returned token is `:pending`. Use `await/4` before relying on it.

  ## Examples

      {:ok, generated} =
        EhKsef.Tokens.generate(config, session,
          permissions: [:invoice_read],
          description: "Read-only reporting"
        )

      generated.reference_number
      #=> "20260901-TK-ABC..."
  """
  @spec generate(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, Generated.t()} | {:error, EhKsef.Error.t()}
  def generate(%EhKsef.Config{} = config, %Session{} = session, opts) do
    with {:ok, permissions} <- validate_permissions(Keyword.get(opts, :permissions)),
         {:ok, description} <- validate_description(Keyword.get(opts, :description)) do
      body = %{"permissions" => permissions, "description" => description}

      "/tokens"
      |> Request.post(access_token: session.access_token, body: {:json, body})
      |> EhKsef.HTTP.request(config)
      |> decode_with(&Generated.from_api/1)
    end
  end

  @doc """
  Lists token metadata, newest first, one page at a time.

  Calls `GET /tokens`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Tokeny-KSeF/paths/~1tokens/get)).

  **What you see depends on your permissions.** With `:credentials_manage` or
  `:credentials_read` you see every token in the context. Without either, a
  token-authenticated session sees only the token it authenticated with, and other
  methods see only tokens they created (allowing for a NIP–PESEL link).

  ## Options

    * `:status` — filter by `t:EhKsef.Tokens.Token.status/0`.
    * `:description` — filter by description.
    * `:author_identifier` / `:author_identifier_type` — filter by creator.
    * `:page_size` — between 10 and 100. Not 1: KSeF refuses a smaller page.
    * `:continuation_token` — from a previous page. This endpoint pages with the
      `x-continuation-token` header, **not** an offset.

  ## Examples

      {:ok, page} = EhKsef.Tokens.list(config, session, status: :active)

      Enum.map(page, & &1.description)

      if EhKsef.Tokens.TokenList.has_more?(page) do
        EhKsef.Tokens.list(config, session, continuation_token: page.continuation_token)
      end
  """
  @spec list(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, TokenList.t()} | {:error, EhKsef.Error.t()}
  def list(%EhKsef.Config{} = config, %Session{} = session, opts \\ []) do
    with :ok <- EhKsef.Limits.check_page_size(Keyword.get(opts, :page_size), :tokens) do
      do_list(config, session, opts)
    end
  end

  @spec do_list(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, TokenList.t()} | {:error, EhKsef.Error.t()}
  defp do_list(config, session, opts) do
    query =
      EhKsef.Util.compact(%{
        status: opts |> Keyword.get(:status) |> optional(&Token.status_param/1),
        description: Keyword.get(opts, :description),
        authorIdentifier: Keyword.get(opts, :author_identifier),
        authorIdentifierType: Keyword.get(opts, :author_identifier_type),
        pageSize: Keyword.get(opts, :page_size)
      })

    "/tokens"
    |> Request.get(
      access_token: session.access_token,
      query: Enum.to_list(query),
      headers: continuation_headers(opts)
    )
    |> EhKsef.HTTP.request(config)
    |> decode_with(&TokenList.from_api/1)
  end

  @doc """
  Reads one token's current metadata and status.

  Calls `GET /tokens/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Tokeny-KSeF)).

  Accepts a reference number, or the `EhKsef.Tokens.Generated` that `generate/3`
  returned.

  ## Examples

      {:ok, token} = EhKsef.Tokens.status(config, session, generated)
      EhKsef.Tokens.Token.usable?(token)
  """
  @spec status(
          EhKsef.Config.t(),
          Session.t(),
          Generated.t() | Token.t() | EhKsef.Types.reference_number()
        ) :: {:ok, Token.t()} | {:error, EhKsef.Error.t()}
  def status(config, session, token_or_reference)

  def status(%EhKsef.Config{} = config, %Session{} = session, %Generated{} = generated),
    do: status(config, session, generated.reference_number)

  def status(%EhKsef.Config{} = config, %Session{} = session, %Token{} = token),
    do: status(config, session, token.reference_number)

  def status(%EhKsef.Config{} = config, %Session{} = session, reference)
      when is_binary(reference) do
    "/tokens/#{reference}"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Token.from_api/1)
  end

  @doc """
  Polls until the token settles — `:active`, `:failed` or `:revoked`.

  Activation is asynchronous and usually quick, but a token is rejected while
  `:pending`, so this is the difference between a token that works and one that
  mysteriously does not.

  Returns the token whatever the outcome; check `EhKsef.Tokens.Token.usable?/1`.
  Returns a `:timeout` error if it has not settled in time.

  ## Options

    * `:timeout` — total milliseconds to wait (default #{@default_timeout}).
    * `:interval` — milliseconds between polls (default #{@default_poll_interval}).

  ## Examples

      {:ok, token} = EhKsef.Tokens.await(config, session, generated)

      unless EhKsef.Tokens.Token.usable?(token) do
        {:error, {token.status, token.status_details}}
      end
  """
  @spec await(
          EhKsef.Config.t(),
          Session.t(),
          Generated.t() | Token.t() | EhKsef.Types.reference_number(),
          keyword()
        ) :: {:ok, Token.t()} | {:error, EhKsef.Error.t()}
  def await(%EhKsef.Config{} = config, %Session{} = session, token_or_reference, opts \\ []) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll(config, session, token_or_reference, interval, deadline)
  end

  @doc """
  Revokes a token, permanently.

  Calls `DELETE /tokens/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Tokeny-KSeF)).

  Revocation cannot be undone: the token moves to `:revoking` and then `:revoked`,
  and a revoked token never authenticates again. Sessions already open with it are
  invalidated when their tokens are refreshed.

  **What you may revoke depends on your permissions.** With `:credentials_manage`
  you may revoke any active token in the context. Without it, a token-authenticated
  session may revoke only the token it authenticated with, and other methods only
  tokens they created.

  ## Examples

      :ok = EhKsef.Tokens.revoke(config, session, generated.reference_number)
  """
  @spec revoke(
          EhKsef.Config.t(),
          Session.t(),
          Generated.t() | Token.t() | EhKsef.Types.reference_number()
        ) :: :ok | {:error, EhKsef.Error.t()}
  def revoke(config, session, token_or_reference)

  def revoke(%EhKsef.Config{} = config, %Session{} = session, %Generated{} = generated),
    do: revoke(config, session, generated.reference_number)

  def revoke(%EhKsef.Config{} = config, %Session{} = session, %Token{} = token),
    do: revoke(config, session, token.reference_number)

  def revoke(%EhKsef.Config{} = config, %Session{} = session, reference)
      when is_binary(reference) do
    "/tokens/#{reference}"
    |> Request.delete(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> case do
      {:ok, %Response{status: status}} when status in 200..299 -> :ok
      {:ok, %Response{} = response} -> {:error, error_from(response)}
      {:error, _reason} = error -> error
    end
  end

  # --- Private --------------------------------------------------------------

  @spec poll(
          EhKsef.Config.t(),
          Session.t(),
          Generated.t() | Token.t() | EhKsef.Types.reference_number(),
          pos_integer(),
          integer()
        ) :: {:ok, Token.t()} | {:error, EhKsef.Error.t()}
  defp poll(config, session, token_or_reference, interval, deadline) do
    with {:ok, token} <- status(config, session, token_or_reference) do
      cond do
        Token.settled?(token) ->
          {:ok, token}

        System.monotonic_time(:millisecond) + interval > deadline ->
          {:error,
           EhKsef.Error.new(
             :timeout,
             "token #{token.reference_number} was still #{inspect(token.status)} when the deadline passed"
           )}

        true ->
          Process.sleep(interval)
          poll(config, session, token_or_reference, interval, deadline)
      end
    end
  end

  @spec validate_permissions(term()) :: {:ok, [String.t()]} | {:error, EhKsef.Error.t()}
  defp validate_permissions(permissions) when is_list(permissions) and permissions != [] do
    known = Token.permissions()

    case Enum.reject(permissions, &(&1 in known)) do
      [] ->
        {:ok, Enum.map(permissions, &Token.permission_param/1)}

      unknown ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "unknown token permissions #{inspect(unknown)}; expected any of #{inspect(known)}"
         )}
    end
  end

  defp validate_permissions(_permissions),
    do:
      {:error, EhKsef.Error.new(:validation, "generate/3 requires a non-empty :permissions list")}

  @spec validate_description(term()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp validate_description(description) when is_binary(description) do
    if String.trim(description) == "" do
      {:error, EhKsef.Error.new(:validation, ":description must not be blank")}
    else
      {:ok, description}
    end
  end

  defp validate_description(_description),
    do: {:error, EhKsef.Error.new(:validation, "generate/3 requires a :description")}

  # `GET /tokens` pages with an opaque header token; `pageOffset` is ignored.
  @spec continuation_headers(keyword()) :: [{String.t(), String.t()}]
  defp continuation_headers(opts) do
    case Keyword.get(opts, :continuation_token) do
      token when is_binary(token) -> [{"x-continuation-token", token}]
      _absent -> []
    end
  end

  @spec optional(term(), (term() -> term())) :: term() | nil
  defp optional(nil, _fun), do: nil
  defp optional(value, fun), do: fun.(value)

  @spec decode_with({:ok, Response.t()} | {:error, EhKsef.Error.t()}, (map() -> {:ok, term()})) ::
          {:ok, term()} | {:error, EhKsef.Error.t()}
  defp decode_with({:ok, %Response{status: status, body: body}}, decoder)
       when status in 200..299 and is_map(body),
       do: decoder.(body)

  defp decode_with({:ok, %Response{status: status, body: body}}, _decoder)
       when status in 200..299,
       do:
         {:error,
          EhKsef.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp decode_with({:ok, %Response{} = response}, _decoder), do: {:error, error_from(response)}
  defp decode_with({:error, _reason} = error, _decoder), do: error

  @spec error_from(Response.t()) :: EhKsef.Error.t()
  defp error_from(%Response{status: status, body: body, headers: headers}),
    do: EhKsef.Error.from_response(status, body, headers)
end
