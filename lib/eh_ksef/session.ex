defmodule EhKsef.Session do
  @moduledoc """
  An authenticated KSeF session: the access token, the refresh token, and when each
  expires.

  Produced by `EhKsef.Auth.authenticate/3` and passed to every call that needs
  authorization. A session is a plain struct, so it can be stored, serialized or
  handed between processes freely — nothing about it is tied to the process that
  created it.

  ## Lifetime

  The access token is short-lived; the refresh token outlives it and mints new
  access tokens through `EhKsef.Auth.refresh/2` without re-authenticating. KSeF
  invalidates both immediately if the underlying permission is withdrawn, so a
  refresh failing with `:unauthorized` means "authenticate again", not "retry".

  `EhKsef.Session.Server` automates refreshing if you want it; the functional API
  works without it.

  ## One active session per context

  KSeF permits a limited number of concurrent authentication sessions per context.
  Revoke a session you are finished with — `EhKsef.Auth.revoke_current_session/2` —
  rather than letting it expire, or a long-running integration will accumulate
  sessions it cannot use.
  """

  @typedoc """
  An authenticated session.

    * `:access_token` — the bearer credential for API calls. **Secret.**
    * `:refresh_token` — mints new access tokens. **Secret**, and longer-lived, so
      worth protecting more carefully than the access token.
    * `:reference_number` — the authentication operation this session came from;
      needed to revoke it by reference rather than as "current".
    * `:context` — the entity this session acts for.
  """
  @type t :: %__MODULE__{
          access_token: EhKsef.Types.access_token(),
          access_token_valid_until: DateTime.t() | nil,
          refresh_token: EhKsef.Types.refresh_token() | nil,
          refresh_token_valid_until: DateTime.t() | nil,
          reference_number: EhKsef.Types.reference_number() | nil,
          context: EhKsef.Context.t() | nil
        }

  @enforce_keys [:access_token]
  defstruct [
    :access_token,
    :access_token_valid_until,
    :refresh_token,
    :refresh_token_valid_until,
    :reference_number,
    :context
  ]

  @doc """
  Decodes the body of `POST /auth/token/redeem`.

  ## Examples

      iex> body = %{
      ...>   "accessToken" => %{"token" => "access", "validUntil" => "2026-09-01T11:00:00+00:00"},
      ...>   "refreshToken" => %{"token" => "refresh", "validUntil" => "2026-09-08T10:00:00+00:00"}
      ...> }
      iex> {:ok, session} = EhKsef.Session.from_api(body)
      iex> {session.access_token, session.refresh_token_valid_until}
      {"access", ~U[2026-09-08 10:00:00Z]}
  """
  @spec from_api(map(), keyword()) :: {:ok, t()} | {:error, EhKsef.Error.t()}
  def from_api(body, opts \\ [])

  def from_api(%{"accessToken" => %{"token" => access}} = body, opts)
      when is_binary(access) do
    refresh = Map.get(body, "refreshToken") || %{}

    {:ok,
     %__MODULE__{
       access_token: access,
       access_token_valid_until: EhKsef.Util.parse_datetime(body["accessToken"]["validUntil"]),
       refresh_token: refresh["token"],
       refresh_token_valid_until: EhKsef.Util.parse_datetime(refresh["validUntil"]),
       reference_number: Keyword.get(opts, :reference_number),
       context: Keyword.get(opts, :context)
     }}
  end

  def from_api(body, _opts) do
    {:error, EhKsef.Error.new(:api, "the token response carried no access token", raw: body)}
  end

  @doc """
  Whether the access token is still valid, with a safety margin.

  The margin exists because a token that expires while a request is in flight fails
  just as hard as one that expired an hour ago. Sixty seconds is enough to cover a
  slow call and modest clock skew.

  Returns `true` when the expiry is unknown — better to attempt the call and let
  KSeF decide than to refuse locally on missing information.

  ## Examples

      iex> session = %EhKsef.Session{
      ...>   access_token: "t",
      ...>   access_token_valid_until: DateTime.add(DateTime.utc_now(), 3600)
      ...> }
      iex> EhKsef.Session.valid?(session)
      true

      iex> session = %EhKsef.Session{
      ...>   access_token: "t",
      ...>   access_token_valid_until: DateTime.add(DateTime.utc_now(), 10)
      ...> }
      iex> EhKsef.Session.valid?(session)
      false

      iex> EhKsef.Session.valid?(%EhKsef.Session{access_token: "t"})
      true
  """
  @spec valid?(t(), keyword()) :: boolean()
  def valid?(session, opts \\ [])

  def valid?(%__MODULE__{access_token_valid_until: nil}, _opts), do: true

  def valid?(%__MODULE__{access_token_valid_until: valid_until}, opts) do
    margin = Keyword.get(opts, :margin, 60)
    now = Keyword.get(opts, :now, DateTime.utc_now())

    DateTime.diff(valid_until, now, :second) > margin
  end

  @doc """
  Whether the refresh token can still be used to mint a new access token.

  ## Examples

      iex> session = %EhKsef.Session{
      ...>   access_token: "t",
      ...>   refresh_token: "r",
      ...>   refresh_token_valid_until: DateTime.add(DateTime.utc_now(), 86_400)
      ...> }
      iex> EhKsef.Session.refreshable?(session)
      true

      iex> EhKsef.Session.refreshable?(%EhKsef.Session{access_token: "t"})
      false
  """
  @spec refreshable?(t(), keyword()) :: boolean()
  def refreshable?(session, opts \\ [])

  def refreshable?(%__MODULE__{refresh_token: nil}, _opts), do: false

  def refreshable?(%__MODULE__{refresh_token_valid_until: nil}, _opts), do: true

  def refreshable?(%__MODULE__{refresh_token_valid_until: valid_until}, opts) do
    now = Keyword.get(opts, :now, DateTime.utc_now())

    DateTime.compare(valid_until, now) == :gt
  end

  @doc """
  Reads the claims out of the access token, which is a JWT.

  Decodes the payload **without verifying the signature** — the signing key is the
  Ministry's and is not published for this purpose. Treat the result as a hint for
  logging and debugging (what context and permissions KSeF believes this session
  has), never as an authorization decision. KSeF enforces permissions server-side.

  Returns `{:error, %EhKsef.Error{kind: :validation}}` if the token is not a JWT.

  ## Examples

      {:ok, claims} = EhKsef.Session.claims(session)
      claims["exp"]
  """
  @spec claims(t()) :: {:ok, map()} | {:error, EhKsef.Error.t()}
  def claims(%__MODULE__{access_token: token}) do
    {:ok, JOSE.JWT.peek_payload(token).fields}
  rescue
    _error ->
      {:error, EhKsef.Error.new(:validation, "the access token is not a readable JWT")}
  end

  defimpl Inspect do
    @moduledoc false
    import Inspect.Algebra

    # Both tokens are live credentials. The refresh token in particular grants
    # continued access, so neither belongs in a log line or a crash dump.
    def inspect(%EhKsef.Session{} = session, opts) do
      concat([
        "#EhKsef.Session<",
        to_doc(
          [
            context: session.context,
            access_token: "**redacted**",
            access_token_valid_until: session.access_token_valid_until,
            refresh_token: if(session.refresh_token, do: "**redacted**"),
            reference_number: session.reference_number
          ],
          opts
        ),
        ">"
      ])
    end
  end
end
