defmodule EhKsef.IntegrationCase do
  @moduledoc """
  Test case for the suite that talks to the **real** KSeF TEST environment.

  Cases run synchronously — `use EhKsef.IntegrationCase` without `async: true` —
  because every test spends real rate-limit budget against a shared system.

  These tests are tagged `:integration` and excluded from a normal run, so
  `mix test` stays offline and needs no credentials. Run them with:

      mix test.integration

  Authentication uses a self-signed certificate over the XAdES path, which TEST
  accepts in place of a qualified signature. No KSeF token, no purchased
  certificate and no secrets in CI are required — each run mints its own identity.

  ## What this costs

  Every test here consumes real rate-limit budget against a shared government
  system. Keep the suite small and sequential (`async: false`), and prefer one
  long test that walks a whole flow over many short ones that each authenticate.

  ## Two cautions from the Ministry of Finance

  TEST accepts self-signed certificates, which means **many integrators can
  authenticate into the same company context** — its data is shared, so use a
  random NIP (`EhKsef.Signer.TestCertificate.random_nip/0`) and never real taxpayer
  data. And TEST undergoes maintenance daily between 16:00 and 18:00 Polish time,
  when a failure may not be yours.
  """

  use ExUnit.CaseTemplate

  using do
    quote do
      import EhKsef.IntegrationCase

      alias EhKsef.{Auth, Certificates, Config, Credential, Error, Invoices, Session, Sessions}

      @moduletag :integration
      @moduletag timeout: :timer.minutes(5)
    end
  end

  setup_all do
    config = EhKsef.Config.new(environment: :test)
    nip = System.get_env("KSEF_NIP") || EhKsef.Signer.TestCertificate.random_nip()

    {:ok, config: config, nip: nip}
  end

  @doc """
  Authenticates with a freshly generated self-signed certificate.

  Returns `{session, nip}`. Registers an `on_exit/1` that revokes the session, so
  a run does not leave sessions open against the shared environment — KSeF permits
  a limited number per context.

  ## Options

    * `:kind` — `:personal` (default) or `:seal`.
    * `:algorithm` — `:ec` (default) or `:rsa`, to exercise both signature paths.
  """
  @spec authenticate!(EhKsef.Config.t(), EhKsef.Types.nip(), keyword()) ::
          {EhKsef.Session.t(), EhKsef.Types.nip()}
  def authenticate!(config, nip, opts \\ []) do
    kind = Keyword.get(opts, :kind, :personal)
    certificate_opts = [nip: nip, algorithm: Keyword.get(opts, :algorithm, :ec)]

    {certificate, key} =
      case kind do
        :personal -> EhKsef.Signer.TestCertificate.personal(config, certificate_opts)
        :seal -> EhKsef.Signer.TestCertificate.seal(config, certificate_opts)
      end

    credential = EhKsef.Credential.Certificate.new(nip: nip, key: key, certificate: certificate)

    # Pace authentications: TEST limits them per source address, and an unpaced
    # suite spends its first minutes backing off instead of testing.
    Process.sleep(Keyword.get(opts, :pace, 1_500))

    case attempt_authentication(config, credential, Keyword.get(opts, :attempts, 4)) do
      {:ok, session} ->
        ExUnit.Callbacks.on_exit(fn -> EhKsef.Auth.revoke_current_session(config, session) end)
        {session, nip}

      {:invalid_nip, error} ->
        retry_with_fresh_nip(config, nip, error, opts)
    end
  end

  # KSeF refused the NIP itself, which is disposable — draw another. Unless the
  # caller pinned one, in which case the failure is genuine.
  @spec retry_with_fresh_nip(EhKsef.Config.t(), EhKsef.Types.nip(), EhKsef.Error.t(), keyword()) ::
          {EhKsef.Session.t(), EhKsef.Types.nip()}
  defp retry_with_fresh_nip(config, nip, error, opts) do
    if System.get_env("KSEF_NIP") || Keyword.get(opts, :retried?, false) do
      flunk("KSeF rejected NIP #{nip}: #{Exception.message(error)}")
    else
      authenticate!(config, EhKsef.Signer.TestCertificate.random_nip(), opts ++ [retried?: true])
    end
  end

  # TEST rate-limits authentication per context and per source address, and a
  # suite that authenticates several times in a row will hit it (error 21401).
  # Backing off is the documented remedy, so retry rather than fail the run.
  @spec attempt_authentication(EhKsef.Config.t(), struct(), pos_integer()) ::
          {:ok, EhKsef.Session.t()} | {:invalid_nip, EhKsef.Error.t()}
  defp attempt_authentication(config, credential, attempts) do
    case EhKsef.Auth.authenticate(config, credential) do
      {:ok, session} ->
        {:ok, session}

      {:error, error} ->
        cond do
          attempts > 1 and rate_limited?(error) ->
            Process.sleep(:timer.seconds(10))
            attempt_authentication(config, credential, attempts - 1)

          invalid_request?(error) ->
            {:invalid_nip, error}

          true ->
            flunk("""
            authentication against the KSeF TEST environment failed:

                #{Exception.message(error)}

            If this is between 16:00 and 18:00 Polish time, TEST is under maintenance.
            """)
        end
    end
  end

  @doc """
  Whether an error is KSeF telling us to slow down.

  Only HTTP 429. Code 21401 is *not* rate limiting despite showing up under
  load — it is "Żądanie jest nieprawidłowe", an invalid request, and retrying it
  unchanged never succeeds. See `invalid_request?/1`.
  """
  @spec rate_limited?(EhKsef.Error.t()) :: boolean()
  def rate_limited?(%EhKsef.Error{} = error), do: error.kind == :rate_limited

  @doc """
  Whether KSeF rejected the request as invalid (code 21401).

  For authentication this usually means the NIP carries a tax-office prefix KSeF
  does not recognise, so the remedy is a different NIP rather than a retry.
  """
  @spec invalid_request?(EhKsef.Error.t()) :: boolean()
  def invalid_request?(%EhKsef.Error{} = error) do
    error.code == 21_401 or Enum.any?(error.details, &(&1.code == 21_401))
  end

  @doc """
  A minimal but schema-valid FA(3) invoice for the given seller NIP.

  The buyer is a second random NIP, so nothing here refers to a real taxpayer.
  """
  @spec sample_invoice(EhKsef.Types.nip(), keyword()) :: binary()
  def sample_invoice(seller_nip, opts \\ []) do
    number = Keyword.get(opts, :number, "TEST/#{System.unique_integer([:positive])}")

    {:ok, xml} =
      EhKsef.Invoice.Builder.build(
        number: number,
        issue_date: Date.utc_today(),
        seller: [
          nip: seller_nip,
          name: "Sprzedawca Testowy",
          address: [line1: "ul. Testowa 1", line2: "00-001 Warszawa"]
        ],
        buyer: [
          nip: EhKsef.Signer.TestCertificate.random_nip(),
          name: "Nabywca Testowy",
          address: [line1: "ul. Kliencka 2", line2: "00-002 Warszawa"]
        ],
        lines: [[description: "Usługa testowa", net_amount: "100.00", vat_rate: "23"]]
      )

    xml
  end

  @doc """
  Polls `fun` until it returns `{:ok, value}` for which `done?` is true.

  KSeF processes sending and exports asynchronously, and the documented way to
  observe them is to poll. Fails the test with the last value on timeout rather
  than looping forever.
  """
  @spec await!((-> {:ok, term()} | {:error, term()}), (term() -> boolean()), keyword()) :: term()
  def await!(fun, done?, opts \\ []) do
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, 120_000)

    do_await(fun, done?, deadline, Keyword.get(opts, :interval, 3_000), nil)
  end

  @spec do_await(function(), function(), integer(), pos_integer(), term()) :: term()
  defp do_await(fun, done?, deadline, interval, last) do
    if System.monotonic_time(:millisecond) > deadline do
      flunk("timed out waiting for KSeF; last value:\n\n    #{inspect(last, pretty: true)}")
    else
      poll_once(fun, done?, deadline, interval)
    end
  end

  @spec poll_once(function(), function(), integer(), pos_integer()) :: term()
  defp poll_once(fun, done?, deadline, interval) do
    case fun.() do
      {:ok, value} ->
        if done?.(value) do
          value
        else
          Process.sleep(interval)
          do_await(fun, done?, deadline, interval, value)
        end

      {:error, error} ->
        flunk("polling KSeF failed: #{Exception.message(error)}")
    end
  end
end
