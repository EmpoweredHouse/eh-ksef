defmodule EhKsef.CertificatesIntegrationTest do
  @moduledoc """
  KSeF certificate enrolment against the real TEST environment.

  This exercises the part of the library with no offline equivalent: the CSR has
  to satisfy KSeF's own parser, and its distinguished name has to match what
  `GET /certificates/enrollments/data` returned, byte for byte. A CSR that
  `openssl req` happily parses can still be rejected here.

  Enrolment is only available on a session authenticated by **signature** — a
  KSeF-token session cannot request a certificate — which is exactly the path
  these tests use.
  """

  use EhKsef.IntegrationCase

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "limits" do
    test "reports the enrolment and certificate allowances", %{config: config, session: session} do
      assert {:ok, limits} = Certificates.limits(config, session)

      assert is_boolean(limits.can_request?)
      assert limits.enrollment.limit > 0
      assert limits.certificate.limit > 0
      assert limits.enrollment.remaining <= limits.enrollment.limit
    end
  end

  describe "enrolment data" do
    test "returns the distinguished name KSeF expects in the CSR",
         %{config: config, session: session, nip: nip} do
      assert {:ok, data} = Certificates.enrollment_data(config, session)

      assert is_binary(data.common_name)
      assert data.country_name == "PL"
      # We authenticated with a personal certificate carrying TINPL-<nip>.
      assert data.serial_number =~ nip
    end
  end

  describe "the full enrolment flow" do
    @describetag timeout: :timer.minutes(10)

    test "builds a CSR KSeF accepts, and issues a certificate we can retrieve",
         %{config: config, session: session} do
      assert {:ok, data} = Certificates.enrollment_data(config, session)

      # The DN must be built from the server's response, never from user input:
      # any drift and KSeF rejects the request.
      assert {:ok, csr, private_key} = Certificates.CSR.build(data)
      assert is_binary(csr)
      assert private_key

      assert {:ok, enrollment} =
               Certificates.enroll(config, session, csr,
                 name: "ksef-ex integration #{System.unique_integer([:positive])}",
                 type: :authentication
               )

      assert is_binary(enrollment.reference_number)

      status =
        await!(
          fn -> Certificates.status(config, session, enrollment) end,
          fn status -> status.status_code >= 200 end,
          timeout: :timer.minutes(5),
          interval: 5_000
        )

      assert status.status_code in 200..299,
             "enrolment failed: #{status.status_code} #{status.status_description}"

      assert serial = status.certificate_serial_number

      assert {:ok, [certificate]} = Certificates.retrieve(config, session, [serial])
      assert certificate.serial_number == serial
      assert certificate.type == :authentication
      # The DER must parse as a real X.509 certificate.
      assert X509.Certificate.from_der!(certificate.der)

      assert {:ok, certificates, _has_more?} = Certificates.query(config, session)
      assert Enum.any?(certificates, &(&1.serial_number == serial))

      assert :ok = Certificates.revoke(config, session, serial)
    end
  end
end
