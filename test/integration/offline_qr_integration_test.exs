defmodule EhKsef.OfflineQRIntegrationTest do
  @moduledoc """
  Offline invoicing and the QR verification codes, against the real KSeF TEST
  environment.

  Offline mode can only be judged by KSeF: the flag is set on submission, but the
  mode comes back in the invoice's metadata, and KSeF may also assign it on its
  own by comparing the issue date with the acceptance date.

  ## What the QR service can and cannot tell us

  `qr-test.ksef.mf.gov.pl` is a single-page application. Measured: it answers
  **HTTP 200 with the same HTML shell for any well-formed path**, valid or not —
  a hash of an invoice that was never sent, or a KOD II signature from the wrong
  key, both return 200. The verdict is computed client-side. So an HTTP status
  cannot confirm that a link verifies, and a test asserting `status < 400` would
  pass for a garbage link.

  What these tests do instead, which is stronger: enrol a real `:offline`
  certificate from KSeF, build KOD II with the matching private key, retrieve the
  issued certificate back from KSeF, and verify our signature against the public
  key **inside the certificate KSeF actually issued**. That exercises the whole
  chain — CSR, enrolment, payload construction, signature encoding — with only
  KSeF's own server-side verdict left unobserved.

  KOD II needs an `:offline` certificate; an `:authentication` one is refused for
  this purpose by design.
  """

  use EhKsef.IntegrationCase

  @moduletag timeout: :timer.minutes(20)

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "offline mode" do
    test "an invoice sent with offlineMode is recorded as offline",
         %{config: config, session: session, nip: nip} do
      number = "OFFLINE/#{System.unique_integer([:positive])}"
      xml = sample_invoice(nip, number: number)

      assert {:ok, sending} = Sending.open_interactive(config, session, form_code: :fa3)
      on_exit(fn -> Sending.close(config, session, sending) end)

      assert {:ok, submitted} =
               Sending.send_invoice(config, session, sending, xml, offline_mode: true)

      accepted =
        await!(
          fn -> Sending.invoice_status(config, session, sending, submitted.reference_number) end,
          fn status -> status.status_code >= 200 end,
          timeout: :timer.minutes(5),
          interval: 3_000
        )

      assert accepted.status_code in 200..299,
             "KSeF rejected the offline invoice: #{accepted.status_code} #{accepted.status_description}"

      ksef_number = accepted.ksef_number

      # The mode is reported back in the invoice's metadata, not in the send response.
      metadata =
        await!(
          fn ->
            Invoices.query_metadata(config, session, recent_filters())
          end,
          fn page -> Enum.any?(page.invoices, &(&1.ksef_number == ksef_number)) end,
          timeout: :timer.minutes(3),
          interval: 5_000
        )

      assert found = Enum.find(metadata.invoices, &(&1.ksef_number == ksef_number))
      assert found.invoicing_mode == :offline
    end

    test "invoices can be filtered by invoicing mode", %{config: config, session: session} do
      assert {:ok, page} =
               Invoices.query_metadata(
                 config,
                 session,
                 Keyword.put(recent_filters(), :invoicing_mode, :offline)
               )

      # Whatever comes back must all be offline; an empty page is a valid answer.
      assert Enum.all?(page.invoices, &(&1.invoicing_mode == :offline))
    end
  end

  describe "KOD I — invoice verification" do
    test "the link KSeF's QR service resolves for a real invoice",
         %{config: config, session: session, nip: nip} do
      number = "QR1/#{System.unique_integer([:positive])}"
      xml = sample_invoice(nip, number: number)
      issue_date = issue_date_of(xml)

      {ksef_number, _submitted} = send_and_await(config, session, xml)

      url = EhKsef.QR.invoice_url(config, nip, issue_date, xml)

      assert url =~ "https://qr-test.ksef.mf.gov.pl/invoice/#{nip}/"
      # Once the number is known it goes beneath the code; OFFLINE until then.
      assert EhKsef.QR.label(ksef_number) == ksef_number

      # The hash identifies the invoice, so check it against the copy KSeF stored
      # rather than only against our local bytes.
      assert {:ok, stored} = Invoices.get(config, session, ksef_number)
      assert EhKsef.QR.invoice_hash(stored) == EhKsef.QR.invoice_hash(xml)

      # The QR service can only be asked whether it routes the path shape.
      assert {:ok, status} = fetch_status(config, url)
      assert status < 400, "KSeF's QR service did not route the link (HTTP #{status})"
    end

    test "a malformed path is not routed at all", %{config: config} do
      # The service answers 200 for any *well-formed* path, valid or not, so this
      # only shows the routing boundary exists. See the moduledoc.
      url = EhKsef.QR.host(config.environment) <> "/invoice/nonsense"

      assert {:ok, 404} = fetch_status(config, url)
    end
  end

  describe "KOD II — issuer verification" do
    @describetag timeout: :timer.minutes(20)

    test "an offline certificate produces a link KSeF verifies",
         %{config: config, session: session, nip: nip} do
      # KOD II requires a certificate of type :offline; :authentication is refused.
      {serial, key} = enrol_offline_certificate(config, session)
      on_exit(fn -> Certificates.revoke(config, session, serial) end)

      xml = sample_invoice(nip, number: "QR2/#{System.unique_integer([:positive])}")

      assert {:ok, url} =
               EhKsef.QR.certificate_url(config, xml,
                 context: EhKsef.Context.nip(nip),
                 seller_nip: nip,
                 serial_number: serial,
                 key: key
               )

      assert url =~ "https://qr-test.ksef.mf.gov.pl/certificate/Nip/#{nip}/#{nip}/#{serial}/"

      # The real check: verify our signature with the public key inside the
      # certificate KSeF issued. If the payload, encoding or algorithm were wrong,
      # this fails — and unlike the HTTP status, it cannot pass by accident.
      assert {:ok, [certificate]} = Certificates.retrieve(config, session, [serial])
      assert certificate.type == :offline

      public_key =
        certificate.der |> X509.Certificate.from_der!() |> X509.Certificate.public_key()

      {payload, signature} = split_signature(url)

      assert EhKsef.Crypto.Signature.verify(payload, signature, public_key, :sha256, :ecdsa),
             "the KOD II signature does not verify against the certificate KSeF issued"

      # The service routes it too.
      assert {:ok, status} = fetch_status(config, url)
      assert status < 400
    end

    test "a signature from another key does not verify against the issued certificate",
         %{config: config, session: session, nip: nip} do
      {serial, _key} = enrol_offline_certificate(config, session)
      on_exit(fn -> Certificates.revoke(config, session, serial) end)

      # A valid serial, signed by a key KSeF never saw.
      impostor = X509.PrivateKey.new_ec(:secp256r1)

      assert {:ok, url} =
               EhKsef.QR.certificate_url(config, sample_invoice(nip),
                 context: EhKsef.Context.nip(nip),
                 seller_nip: nip,
                 serial_number: serial,
                 key: impostor
               )

      assert {:ok, [certificate]} = Certificates.retrieve(config, session, [serial])

      public_key =
        certificate.der |> X509.Certificate.from_der!() |> X509.Certificate.public_key()

      {payload, signature} = split_signature(url)

      refute EhKsef.Crypto.Signature.verify(payload, signature, public_key, :sha256, :ecdsa)
    end
  end

  # --- Helpers --------------------------------------------------------------

  defp recent_filters do
    [
      subject_type: :subject1,
      date_type: :invoicing,
      date_from: DateTime.add(DateTime.utc_now(), -2, :hour),
      date_to: DateTime.add(DateTime.utc_now(), 2, :hour)
    ]
  end

  defp send_and_await(config, session, xml) do
    {:ok, sending} = Sending.open_interactive(config, session, form_code: :fa3)
    on_exit(fn -> Sending.close(config, session, sending) end)

    {:ok, submitted} = Sending.send_invoice(config, session, sending, xml)

    accepted =
      await!(
        fn -> Sending.invoice_status(config, session, sending, submitted.reference_number) end,
        fn status -> status.status_code >= 200 end,
        timeout: :timer.minutes(5),
        interval: 3_000
      )

    assert accepted.status_code in 200..299,
           "KSeF rejected the invoice: #{accepted.status_code} #{accepted.status_description}"

    {accepted.ksef_number, submitted}
  end

  defp enrol_offline_certificate(config, session) do
    {:ok, data} = Certificates.enrollment_data(config, session)
    {:ok, csr, key} = Certificates.CSR.build(data)

    {:ok, enrollment} =
      Certificates.enroll(config, session, csr,
        name: "ksef-ex KOD II #{System.unique_integer([:positive])}",
        type: :offline
      )

    status =
      await!(
        fn -> Certificates.status(config, session, enrollment) end,
        fn status -> status.status_code >= 200 end,
        timeout: :timer.minutes(8),
        interval: 5_000
      )

    assert status.status_code in 200..299,
           "offline certificate enrolment failed: #{status.status_code} #{status.status_description}"

    {status.certificate_serial_number, key}
  end

  # The signed payload is the URL without its scheme and without the trailing
  # signature segment; see EhKsef.QR.certificate_url/3.
  defp split_signature(url) do
    {offset, _length} = url |> :binary.matches("/") |> List.last()
    <<payload::binary-size(^offset), "/", signature::binary>> = url

    {String.replace_prefix(payload, "https://", ""),
     Base.url_decode64!(signature, padding: false)}
  end

  defp issue_date_of(xml) do
    {:ok, invoice} = EhKsef.Invoice.Parser.parse(xml)
    invoice.issue_date
  end

  # The QR service is a separate host from the API, so it is reached directly
  # rather than through EhKsef.HTTP, and only its status code matters here.
  defp fetch_status(config, url) do
    request = %EhKsef.HTTP.Request{method: :get, path: "/qr", raw_url: url, idempotent?: true}

    case EhKsef.HTTP.request(request, %{config | max_retries: 0}) do
      {:ok, response} -> {:ok, response.status}
      {:error, error} -> {:error, error}
    end
  end
end
