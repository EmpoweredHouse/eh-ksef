defmodule EhKsef.Server.Send do
  @moduledoc """
  The headless service's one-shot invoice submission.

  A caller that only wants to issue an invoice should not have to orchestrate a
  session: open, send, close, poll, fetch UPO. This does all of it for one document
  and returns the outcome, which is what a REST client actually wants from
  `POST /v1/invoices`.

  ## Waiting is opt-in

  With `?wait=true` the call blocks until KSeF finishes validating and returns the
  KSeF number and the UPO. Without it, the reference numbers come back immediately
  and the caller polls. Waiting is convenient and can take minutes, so it is a
  deliberate choice rather than the default.

  Either way the session is closed, because the UPO — the legal proof of issue — is
  only generated on close.
  """

  alias EhKsef.{Sending, UPO}

  @doc """
  Sends one invoice in a session of its own.

  `params` is the request's query string. `wait=true` blocks for the outcome;
  `form_code` selects the schema.

  Returns `{:ok, map}` for the router to render, or `{:error, %EhKsef.Error{}}`.

  ## Examples

      {:ok, result} = EhKsef.Server.Send.run(config, session, invoice_xml, %{"wait" => "true"})
      result.ksef_number
  """
  @spec run(EhKsef.Config.t(), EhKsef.Session.t(), binary() | nil, map()) ::
          {:ok, map()} | {:error, EhKsef.Error.t()}
  def run(_config, _session, body, _params) when body in [nil, ""],
    do: {:error, EhKsef.Error.new(:validation, "the request body must be the invoice XML")}

  def run(config, session, invoice_xml, params) do
    form_code = form_code(params)

    with {:ok, sending} <- Sending.open_interactive(config, session, form_code: form_code),
         {:ok, submitted} <- Sending.send_invoice(config, session, sending, invoice_xml),
         # Always close: the UPO is only generated on close, and an abandoned
         # session counts against the per-context limit until it expires.
         :ok <- Sending.close(config, session, sending) do
      finish(config, session, sending, submitted, params)
    end
  end

  @spec finish(EhKsef.Config.t(), EhKsef.Session.t(), Sending.Session.t(), struct(), map()) ::
          {:ok, map()} | {:error, EhKsef.Error.t()}
  defp finish(config, session, sending, submitted, params) do
    if wait?(params) do
      await(config, session, sending, submitted)
    else
      {:ok,
       %{
         session_reference_number: sending.reference_number,
         invoice_reference_number: submitted.reference_number,
         status: "pending"
       }}
    end
  end

  @spec await(EhKsef.Config.t(), EhKsef.Session.t(), Sending.Session.t(), struct()) ::
          {:ok, map()} | {:error, EhKsef.Error.t()}
  defp await(config, session, sending, submitted) do
    with {:ok, _info} <- Sending.await(config, session, sending),
         {:ok, status} <-
           Sending.invoice_status(config, session, sending, submitted.reference_number) do
      {:ok,
       %{
         session_reference_number: sending.reference_number,
         invoice_reference_number: submitted.reference_number,
         ksef_number: status.ksef_number,
         status: outcome(status),
         errors: status.errors,
         upo: upo(config, session, sending, status)
       }}
    end
  end

  @spec upo(EhKsef.Config.t(), EhKsef.Session.t(), Sending.Session.t(), struct()) :: map() | nil
  defp upo(config, session, sending, status) do
    with true <- Sending.InvoiceStatus.accepted?(status),
         {:ok, xml} <-
           Sending.invoice_upo(config, session, sending, status.reference_number),
         {:ok, parsed} <- UPO.parse(xml) do
      # The signed XML is the evidence, so it is returned alongside the summary
      # rather than replaced by it.
      %{reference_number: parsed.reference_number, xml: xml}
    else
      _unavailable -> nil
    end
  end

  @spec outcome(struct()) :: String.t()
  defp outcome(status) do
    cond do
      Sending.InvoiceStatus.accepted?(status) -> "accepted"
      Sending.InvoiceStatus.rejected?(status) -> "rejected"
      true -> "pending"
    end
  end

  @spec wait?(map()) :: boolean()
  defp wait?(params), do: Map.get(params, "wait") in ["true", "1", true]

  @spec form_code(map()) :: EhKsef.Types.form_code()
  defp form_code(params) do
    case Map.get(params, "form_code") do
      "FA(2)" -> :fa2
      "fa2" -> :fa2
      "FA_RR" -> :fa_rr
      _default -> :fa3
    end
  end
end
