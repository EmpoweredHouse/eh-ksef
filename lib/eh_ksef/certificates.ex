defmodule EhKsef.Certificates do
  @moduledoc """
  Managing KSeF certificates: checking limits, enrolling, retrieving, and revoking.

  A KSeF certificate is issued by KSeF itself. It is not a qualified certificate,
  but it is honoured for authentication — which makes it the practical way to run an
  unattended integration that needs the signature path (certificate enrolment,
  say) without keeping a qualified certificate on a server.

  ## The enrolment flow

      1. limits/2            GET  /certificates/limits            check the allowance
      2. enrollment_data/2   GET  /certificates/enrollments/data   the DN KSeF will issue
      3. CSR.build/2         —                                     make a key and request
      4. enroll/4            POST /certificates/enrollments        submit
      5. await/3             GET  /certificates/enrollments/{ref}  wait for issue
      6. retrieve/3          POST /certificates/retrieve           collect it

  `request/3` runs steps 2 through 6 in one call.

  ## Two constraints worth knowing before you start

  **You must be authenticated by signature.** Steps 2 and the revocation endpoint
  are unavailable to a session authenticated with a KSeF token, because the
  enrolment data is derived from the certificate you signed with. Use
  `EhKsef.Credential.Certificate`.

  **You can only enrol on your own behalf.** The distinguished name comes from
  KSeF, and a request that alters it is rejected. `EhKsef.Certificates.CSR` gives you
  no way to change it, deliberately.

  ## Keep the private key

  KSeF never sees the private key and cannot reissue it. Losing it makes the
  certificate useless. Store it as you would any production secret — see
  `EhKsef.Certificates.CSR`.

  ## Reference

    * [Certyfikaty KSeF](https://github.com/CIRFMF/ksef-api/blob/main/certyfikaty-KSeF.md)
    * [Certyfikaty](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty)
  """

  alias EhKsef.Certificates.{Certificate, CSR, Enrollment, EnrollmentData, Limits}
  alias EhKsef.HTTP.{Request, Response}
  alias EhKsef.Session

  @default_poll_interval 2_000
  @default_timeout 120_000

  @doc """
  Runs the whole enrolment: fetches the subject data, builds a CSR, submits it,
  waits for issue, and retrieves the certificate.

  Returns `{:ok, certificate, private_key}`. **Keep the private key** — KSeF cannot
  reissue it.

  ## Options

    * `:name` — the certificate's display name in KSeF. Default `"ksef-ex"`.
    * `:type` — `:authentication` (default) or `:offline`.
    * `:valid_from` — requested start of validity.
    * `:key`, `:key_type`, `:curve`, `:key_size` — passed to `EhKsef.Certificates.CSR.build/2`.
    * `:timeout`, `:interval` — polling behaviour; see `await/3`.

  Polling blocks the calling process.

  ## Examples

      {:ok, certificate, private_key} =
        EhKsef.Certificates.request(config, session, name: "Billing integration")

      File.write!("ksef.key", X509.PrivateKey.to_pem(private_key))
      {:ok, pem} = EhKsef.Certificates.Certificate.to_pem(certificate)
      File.write!("ksef.crt", pem)
  """
  @spec request(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, Certificate.t(), term()} | {:error, EhKsef.Error.t()}
  def request(%EhKsef.Config{} = config, %Session{} = session, opts \\ []) do
    with {:ok, data} <- enrollment_data(config, session),
         {:ok, csr, private_key} <- CSR.build(data, opts),
         {:ok, enrollment} <- enroll(config, session, csr, opts),
         {:ok, issued} <- await(config, session, enrollment, opts),
         {:ok, certificates} <-
           retrieve(config, session, [issued.certificate_serial_number]) do
      case certificates do
        [certificate | _rest] ->
          {:ok, certificate, private_key}

        [] ->
          # The private key is now unrecoverable, so say what happened rather
          # than returning an empty list the caller has to interpret.
          {:error,
           EhKsef.Error.new(
             :api,
             "KSeF issued certificate #{issued.certificate_serial_number} but returned no " <>
               "bytes for it; retry with EhKsef.Certificates.retrieve/3",
             reference_number: issued.reference_number
           )}
      end
    end
  end

  @doc """
  Returns the subject's certificate allowances.

  Calls `GET /certificates/limits`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1limits/get)).

  ## Examples

      {:ok, limits} = EhKsef.Certificates.limits(config, session)
      if limits.can_request?, do: EhKsef.Certificates.request(config, session)
  """
  @spec limits(EhKsef.Config.t(), Session.t()) :: {:ok, Limits.t()} | {:error, EhKsef.Error.t()}
  def limits(%EhKsef.Config{} = config, %Session{} = session) do
    "/certificates/limits"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Limits.from_api/1)
  end

  @doc """
  Returns the distinguished name KSeF will issue the certificate under.

  Calls `GET /certificates/enrollments/data`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1enrollments~1data/get)).

  **Requires signature-based authentication.** A KSeF-token session gets a
  `:forbidden` error here, because there is no certificate to derive the data from.

  The result must be used verbatim in the CSR — see `EhKsef.Certificates.CSR`.

  ## Examples

      {:ok, data} = EhKsef.Certificates.enrollment_data(config, session)
      data.common_name
  """
  @spec enrollment_data(EhKsef.Config.t(), Session.t()) ::
          {:ok, EnrollmentData.t()} | {:error, EhKsef.Error.t()}
  def enrollment_data(%EhKsef.Config{} = config, %Session{} = session) do
    "/certificates/enrollments/data"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&EnrollmentData.from_api/1)
  end

  @doc """
  Submits a certificate request.

  Calls `POST /certificates/enrollments`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1enrollments/post)).

  `csr` is raw DER, as returned by `EhKsef.Certificates.CSR.build/2`; it is
  Base64-encoded here.

  ## Options

    * `:name` — display name in KSeF. Default `"ksef-ex"`.
    * `:type` — `:authentication` (default) or `:offline`.
    * `:valid_from` — requested start of validity, a `DateTime`.

  ## Examples

      {:ok, csr, key} = EhKsef.Certificates.CSR.build(data)
      {:ok, enrollment} = EhKsef.Certificates.enroll(config, session, csr, name: "Billing")
  """
  @spec enroll(EhKsef.Config.t(), Session.t(), binary(), keyword()) ::
          {:ok, Enrollment.t()} | {:error, EhKsef.Error.t()}
  def enroll(%EhKsef.Config{} = config, %Session{} = session, csr, opts \\ []) do
    body =
      EhKsef.Util.compact(%{
        "certificateName" => Keyword.get(opts, :name, "ksef-ex"),
        "certificateType" =>
          opts |> Keyword.get(:type, :authentication) |> Certificate.type_param(),
        "csr" => Base.encode64(csr),
        "validFrom" => opts |> Keyword.get(:valid_from) |> format_optional_datetime()
      })

    "/certificates/enrollments"
    |> Request.post(access_token: session.access_token, body: {:json, body})
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Enrollment.from_submission/1)
  end

  @doc """
  Reports the progress of a certificate request.

  Calls `GET /certificates/enrollments/{referenceNumber}`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1enrollments~1%7BreferenceNumber%7D/get)).
  Available for seven days.

  Returns the `EhKsef.Certificates.Enrollment` for any outcome, including rejection —
  inspect `issued?/1` and `failed?/1`. Use `await/3` to wait for completion.

  ## Examples

      {:ok, enrollment} = EhKsef.Certificates.status(config, session, "20260901-CE-ABC")
      EhKsef.Certificates.Enrollment.issued?(enrollment)
  """
  @spec status(EhKsef.Config.t(), Session.t(), Enrollment.t() | EhKsef.Types.reference_number()) ::
          {:ok, Enrollment.t()} | {:error, EhKsef.Error.t()}
  def status(config, session, enrollment_or_reference)

  def status(%EhKsef.Config{} = config, %Session{} = session, %Enrollment{} = enrollment),
    do: status(config, session, enrollment.reference_number)

  def status(%EhKsef.Config{} = config, %Session{} = session, reference_number)
      when is_binary(reference_number) do
    "/certificates/enrollments/#{reference_number}"
    |> Request.get(access_token: session.access_token)
    |> EhKsef.HTTP.request(config)
    |> decode_with(&Enrollment.from_status(&1, reference_number))
  end

  @doc """
  Polls `status/3` until the certificate is issued, rejected, or the timeout passes.

  Blocks the calling process. Rejection is returned as an error carrying KSeF's own
  status code and description; a timeout is `:timeout` and does not mean the request
  failed.

  ## Options

    * `:timeout` — total wait, in milliseconds. Default `120_000`.
    * `:interval` — delay between polls. Default `2_000`.

  ## Examples

      {:ok, issued} = EhKsef.Certificates.await(config, session, enrollment, timeout: 60_000)
      issued.certificate_serial_number
  """
  @spec await(EhKsef.Config.t(), Session.t(), Enrollment.t(), keyword()) ::
          {:ok, Enrollment.t()} | {:error, EhKsef.Error.t()}
  def await(
        %EhKsef.Config{} = config,
        %Session{} = session,
        %Enrollment{} = enrollment,
        opts \\ []
      ) do
    interval = Keyword.get(opts, :interval, @default_poll_interval)
    deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout, @default_timeout)

    poll(config, session, enrollment, interval, deadline)
  end

  @doc """
  Lists certificate metadata matching the given filters.

  Calls `POST /certificates/query`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1query/post)).
  With no filters it returns everything, newest request first.

  ## Options

    * `:serial_number`, `:name` — exact matches.
    * `:type` — `:authentication` or `:offline`.
    * `:status` — `:active`, `:blocked`, `:revoked` or `:expired`.
    * `:expires_after` — a `DateTime`; useful for finding what is about to lapse.
    * `:page_size`, `:page_offset` — paging.

  Returns `{:ok, certificates, has_more?}`.

  ## Examples

      {:ok, certificates, _more?} = EhKsef.Certificates.query(config, session, status: :active)
      Enum.map(certificates, & &1.serial_number)
  """
  @spec query(EhKsef.Config.t(), Session.t(), keyword()) ::
          {:ok, [Certificate.t()], boolean()} | {:error, EhKsef.Error.t()}
  def query(%EhKsef.Config{} = config, %Session{} = session, opts \\ []) do
    body =
      EhKsef.Util.compact(%{
        "certificateSerialNumber" => Keyword.get(opts, :serial_number),
        "name" => Keyword.get(opts, :name),
        "type" => opts |> Keyword.get(:type) |> optional(&Certificate.type_param/1),
        "status" => opts |> Keyword.get(:status) |> optional(&Certificate.status_param/1),
        "expiresAfter" => opts |> Keyword.get(:expires_after) |> format_optional_datetime()
      })

    query =
      EhKsef.Util.compact(%{
        pageSize: Keyword.get(opts, :page_size),
        pageOffset: Keyword.get(opts, :page_offset)
      })

    request =
      Request.post("/certificates/query",
        access_token: session.access_token,
        body: {:json, body},
        query: Enum.to_list(query),
        # A filtered read, despite the POST — safe to retry.
        idempotent?: true
      )

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, decoded} <- ensure_success(response),
         {:ok, certificates} <-
           decode_all(Map.get(decoded, "certificates", []), &Certificate.from_metadata/1) do
      {:ok, certificates, Map.get(decoded, "hasMore", false)}
    end
  end

  @doc """
  Retrieves certificates by serial number.

  Calls `POST /certificates/retrieve`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1retrieve/post)).

  The returned structs carry `:der`; use `EhKsef.Certificates.Certificate.to_pem/1` to
  write one to disk.

  ## Examples

      {:ok, [certificate]} = EhKsef.Certificates.retrieve(config, session, ["01ABCDEF"])
      {:ok, pem} = EhKsef.Certificates.Certificate.to_pem(certificate)
  """
  @spec retrieve(EhKsef.Config.t(), Session.t(), [EhKsef.Types.certificate_serial()]) ::
          {:ok, [Certificate.t()]} | {:error, EhKsef.Error.t()}
  def retrieve(%EhKsef.Config{} = config, %Session{} = session, serial_numbers)
      when is_list(serial_numbers) do
    request =
      Request.post("/certificates/retrieve",
        access_token: session.access_token,
        body: {:json, %{"certificateSerialNumbers" => serial_numbers}},
        idempotent?: true
      )

    with {:ok, %Response{} = response} <- EhKsef.HTTP.request(request, config),
         {:ok, decoded} <- ensure_success(response) do
      decode_all(Map.get(decoded, "certificates", []), &Certificate.from_retrieval/1)
    end
  end

  @doc """
  Revokes a certificate.

  Calls `POST /certificates/{certificateSerialNumber}/revoke`
  ([docs](https://api.ksef.mf.gov.pl/docs/v2/index.html#tag/Certyfikaty/paths/~1certificates~1%7BcertificateSerialNumber%7D~1revoke/post)).

  **Not available to a KSeF-token session**, and a subject may only revoke its own
  certificates (or ones linked through a NIP–PESEL association).

  Revocation is permanent.

  ## Options

    * `:reason` — `:unspecified` (default), `:superseded`, or `:key_compromise`.
      Use `:key_compromise` when the private key may have leaked; it is the reason
      that matters, and it is worth recording accurately.

  ## Examples

      :ok = EhKsef.Certificates.revoke(config, session, "01ABCDEF", reason: :superseded)
  """
  @spec revoke(EhKsef.Config.t(), Session.t(), EhKsef.Types.certificate_serial(), keyword()) ::
          :ok | {:error, EhKsef.Error.t()}
  def revoke(%EhKsef.Config{} = config, %Session{} = session, serial_number, opts \\ []) do
    case revocation_reason(Keyword.get(opts, :reason, :unspecified)) do
      {:ok, reason} ->
        "/certificates/#{serial_number}/revoke"
        |> Request.post(
          access_token: session.access_token,
          body: {:json, %{"revocationReason" => reason}}
        )
        |> EhKsef.HTTP.request(config)
        |> discard_body()

      {:error, _reason} = error ->
        error
    end
  end

  # --- Private --------------------------------------------------------------

  @spec revocation_reason(term()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp revocation_reason(:unspecified), do: {:ok, "Unspecified"}
  defp revocation_reason(:superseded), do: {:ok, "Superseded"}
  defp revocation_reason(:key_compromise), do: {:ok, "KeyCompromise"}

  defp revocation_reason(other) do
    {:error,
     EhKsef.Error.new(
       :validation,
       ":reason must be :unspecified, :superseded or :key_compromise, got #{inspect(other)}"
     )}
  end

  @spec poll(EhKsef.Config.t(), Session.t(), Enrollment.t(), pos_integer(), integer()) ::
          {:ok, Enrollment.t()} | {:error, EhKsef.Error.t()}
  defp poll(config, session, enrollment, interval, deadline) do
    with {:ok, current} <- status(config, session, enrollment) do
      cond do
        Enrollment.issued?(current) ->
          {:ok, current}

        Enrollment.failed?(current) ->
          {:error,
           EhKsef.Error.new(
             :api,
             current.status_description || "the certificate request was rejected",
             code: current.status_code,
             reference_number: current.reference_number
           )}

        true ->
          wait(config, session, enrollment, interval, deadline)
      end
    end
  end

  @spec wait(EhKsef.Config.t(), Session.t(), Enrollment.t(), pos_integer(), integer()) ::
          {:ok, Enrollment.t()} | {:error, EhKsef.Error.t()}
  defp wait(config, session, enrollment, interval, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error,
       EhKsef.Error.new(
         :timeout,
         "certificate request #{enrollment.reference_number} was still being processed when " <>
           "the timeout elapsed; it may yet be issued — poll EhKsef.Certificates.status/3",
         reference_number: enrollment.reference_number
       )}
    else
      Process.sleep(min(interval, remaining))
      poll(config, session, enrollment, interval, deadline)
    end
  end

  @spec decode_with({:ok, Response.t()} | {:error, EhKsef.Error.t()}, (map() -> term())) :: term()
  defp decode_with({:ok, %Response{} = response}, decoder) do
    with {:ok, body} <- ensure_success(response), do: decoder.(body)
  end

  defp decode_with({:error, _reason} = error, _decoder), do: error

  @spec decode_all([map()], (map() -> {:ok, term()} | {:error, EhKsef.Error.t()})) ::
          {:ok, [term()]} | {:error, EhKsef.Error.t()}
  defp decode_all(entries, decoder) do
    entries
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case decoder.(entry) do
        {:ok, decoded} -> {:cont, {:ok, [decoded | acc]}}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, decoded} -> {:ok, Enum.reverse(decoded)}
      error -> error
    end
  end

  @spec ensure_success(Response.t()) :: {:ok, map()} | {:error, EhKsef.Error.t()}
  defp ensure_success(%Response{status: status, body: body})
       when status in 200..299 and is_map(body),
       do: {:ok, body}

  defp ensure_success(%Response{status: status, body: body}) when status in 200..299,
    do: {:error, EhKsef.Error.new(:api, "expected a JSON object, got #{inspect(body, limit: 5)}")}

  defp ensure_success(%Response{} = response),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  @spec discard_body({:ok, Response.t()} | {:error, EhKsef.Error.t()}) ::
          :ok | {:error, EhKsef.Error.t()}
  defp discard_body({:ok, %Response{status: status}}) when status in 200..299, do: :ok

  defp discard_body({:ok, %Response{} = response}),
    do: {:error, EhKsef.Error.from_response(response.status, response.body, response.headers)}

  defp discard_body({:error, _reason} = error), do: error

  @spec optional(term(), (term() -> term())) :: term() | nil
  defp optional(nil, _fun), do: nil
  defp optional(value, fun), do: fun.(value)

  @spec format_optional_datetime(DateTime.t() | nil) :: String.t() | nil
  defp format_optional_datetime(nil), do: nil
  defp format_optional_datetime(datetime), do: EhKsef.Util.format_datetime(datetime)
end
