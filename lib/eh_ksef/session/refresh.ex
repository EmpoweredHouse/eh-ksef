defmodule EhKsef.Session.Refresh do
  @moduledoc false

  # Keeps a read going past the access token's life.
  #
  # KSeF's access token lasts "kilkanaście minut" (its `exp`; the API's own example is
  # 15 minutes), the refresh token up to seven days, and the refresh token may be used
  # any number of times
  # (https://github.com/CIRFMF/ksef-api/blob/main/uwierzytelnianie.md). A first sync
  # under KSeF's request limits — 20 metadata pages and 64 invoices an hour — outlives
  # the access token many times over, and its 401 reads exactly like a refused
  # credential although nothing was refused. So a read refreshes the token itself,
  # rather than every caller having to.
  #
  # Only reads go through here: the request is sent a second time after a 401, which is
  # safe only for a request that changes nothing. The refresh itself is never retried —
  # it is `idempotent?: false`, like every call that spends authentication state.

  alias EhKsef.Session

  @typedoc "Sends one request with the session it is given."
  @type request :: (Session.t() -> {:ok, term()} | {:error, EhKsef.Error.t()})

  @doc """
  Runs a read with a usable access token, and returns the session it ended with.

  The token is refreshed first when it is about to expire (`Session.valid?/1`), and
  once more after a 401 when that refresh has not just happened. A session with no
  usable refresh token is used as given, so a 401 then is returned unchanged — the
  caller must authenticate again.
  """
  @spec run(EhKsef.Config.t(), Session.t(), request()) ::
          {:ok, term(), Session.t()} | {:error, EhKsef.Error.t()}
  def run(%EhKsef.Config{} = config, %Session{} = session, request)
      when is_function(request, 1) do
    with {:ok, session, refreshed?} <- ahead_of_expiry(config, session) do
      case request.(session) do
        {:ok, value} ->
          {:ok, value, session}

        {:error, %EhKsef.Error{kind: :unauthorized}} = unauthorized when not refreshed? ->
          after_unauthorized(config, session, request, unauthorized)

        {:error, _reason} = error ->
          error
      end
    end
  end

  @spec ahead_of_expiry(EhKsef.Config.t(), Session.t()) ::
          {:ok, Session.t(), boolean()} | {:error, EhKsef.Error.t()}
  defp ahead_of_expiry(config, session) do
    if Session.valid?(session) or not Session.refreshable?(session) do
      {:ok, session, false}
    else
      config |> EhKsef.Auth.refresh(session) |> refreshed(session)
    end
  end

  @spec refreshed({:ok, Session.t()} | {:error, EhKsef.Error.t()}, Session.t()) ::
          {:ok, Session.t(), boolean()} | {:error, EhKsef.Error.t()}
  defp refreshed({:ok, fresh}, _session), do: {:ok, fresh, true}

  # The refresh is not retried, so a blip on it must not fail a request the current
  # token can still make. Once the token has expired, the refresh's error is the one
  # that says what is wrong.
  defp refreshed({:error, _reason} = error, session) do
    if Session.valid?(session, margin: 0), do: {:ok, session, false}, else: error
  end

  @spec after_unauthorized(
          EhKsef.Config.t(),
          Session.t(),
          request(),
          {:error, EhKsef.Error.t()}
        ) :: {:ok, term(), Session.t()} | {:error, EhKsef.Error.t()}
  defp after_unauthorized(config, session, request, unauthorized) do
    if Session.refreshable?(session) do
      # A refused refresh is the real answer — the session is finished — so its error
      # replaces the 401 rather than hiding behind it.
      with {:ok, fresh} <- EhKsef.Auth.refresh(config, session),
           {:ok, value} <- request.(fresh) do
        {:ok, value, fresh}
      end
    else
      unauthorized
    end
  end
end
