defmodule EhKsef.AuthIntegrationTest do
  @moduledoc """
  Authentication against the real KSeF TEST environment, over the XAdES path with
  a self-signed certificate.

  This is the test that matters most: it is the only place where the XAdES
  signature this library produces is judged by KSeF itself rather than by
  `xmlsec1`. If the canonicalization, the digest references or the certificate
  attributes are wrong, authentication fails here and nowhere else.
  """

  use EhKsef.IntegrationCase

  # One authentication shared by every test that only needs *a* session. TEST
  # rate-limits authentication per context, so a suite that authenticates in each
  # test spends its budget on setup rather than on coverage.
  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "the public endpoints" do
    test "issues a challenge", %{config: config} do
      assert {:ok, challenge} = Auth.challenge(config)

      assert is_binary(challenge.challenge)
      assert challenge.timestamp_ms > 0
      # The challenge encodes its own issue date; a stale one is a clock problem.
      assert challenge.challenge =~ ~r/^\d{8}-CR-/
    end

    test "publishes Ministry of Finance public keys", %{config: config} do
      assert {:ok, certificate} = EhKsef.KeyStore.API.fetch(:symmetric_key_encryption, config)

      assert is_binary(certificate.public_key_id)
      assert :symmetric_key_encryption in certificate.usages
      assert DateTime.compare(certificate.valid_to, DateTime.utc_now()) == :gt
    end
  end

  describe "XAdES authentication with a self-signed certificate" do
    test "authenticates a natural person using an EC key", %{session: session, nip: nip} do
      assert is_binary(session.access_token)
      assert is_binary(session.refresh_token)
      assert DateTime.compare(session.access_token_valid_until, DateTime.utc_now()) == :gt
      assert session.context.value == nip
    end

    test "authenticates a natural person using an RSA key", %{config: config} do
      nip = EhKsef.Signer.TestCertificate.random_nip()

      # Exercises the RSA branch of the signer, which the EC path never touches.
      {session, ^nip} = authenticate!(config, nip, kind: :personal, algorithm: :rsa)

      assert is_binary(session.access_token)
    end

    test "authenticates an organization by company seal", %{config: config} do
      nip = EhKsef.Signer.TestCertificate.random_nip()

      {session, ^nip} = authenticate!(config, nip, kind: :seal)

      assert is_binary(session.access_token)
    end

    test "the access token carries the context we asked for", %{session: session, nip: nip} do
      assert {:ok, claims} = Session.claims(session)
      # KSeF spells the context into the token; exactly which claim varies, so
      # assert on the value appearing rather than on a claim name.
      assert claims |> Map.values() |> Enum.map(&to_string/1) |> Enum.any?(&(&1 =~ nip))
    end

    test "refreshing yields a usable token", %{config: config, session: session} do
      assert {:ok, refreshed} = Auth.refresh(config, session)
      assert is_binary(refreshed.access_token)

      # The refreshed token must actually work.
      assert {:ok, _limits} = Certificates.limits(config, refreshed)
    end

    test "a certificate whose NIP differs from the context is rejected", %{config: config} do
      # KSeF reads the signer's identity from the certificate and checks it holds a
      # permission for the requested context. A mismatch must not authenticate.
      context_nip = EhKsef.Signer.TestCertificate.random_nip()
      other_nip = EhKsef.Signer.TestCertificate.random_nip()

      {certificate, key} = EhKsef.Signer.TestCertificate.personal(config, nip: other_nip)

      credential =
        Credential.Certificate.new(nip: context_nip, key: key, certificate: certificate)

      assert {:error, %Error{}} = Auth.authenticate(config, credential)
    end

    test "an expired challenge is rejected", %{config: config} do
      # A challenge lives 10 minutes. Submitting a syntactically valid signature
      # over a made-up challenge proves KSeF is checking it rather than accepting
      # any well-formed document.
      nip = EhKsef.Signer.TestCertificate.random_nip()
      {certificate, key} = EhKsef.Signer.TestCertificate.personal(config, nip: nip)
      credential = Credential.Certificate.new(nip: nip, key: key, certificate: certificate)

      fabricated = %EhKsef.Auth.Challenge{
        challenge: "20200101-CR-0000000000-0000000000-00",
        timestamp: ~U[2020-01-01 00:00:00Z],
        timestamp_ms: 1_577_836_800_000
      }

      assert {:error, %Error{}} = Credential.Certificate.submit(credential, fabricated, config)
    end
  end

  describe "session lifecycle" do
    test "lists the current session with parsed fields", %{config: config, session: session} do
      assert {:ok, page} = Auth.list_sessions(config, session)

      assert current = Enum.find(page, & &1.current?)
      assert current.reference_number == session.reference_number
      # We authenticated by self-signed certificate over the XAdES path.
      assert current.method == :qualified_signature
      assert current.method_category == "XadesSignature"
      assert Auth.SessionInfo.successful?(current)
      assert current.token_redeemed?
    end

    test "a revoked session disappears from the listing", %{config: config, nip: nip} do
      # A throwaway session, so revoking it does not disturb the shared one.
      {doomed, _nip} = authenticate!(config, nip)

      assert :ok = Auth.revoke_current_session(config, doomed)

      # Revocation is not synchronous for the *token* — it keeps working briefly —
      # but the session leaves the listing. Assert the observable thing.
      assert {:ok, page} = Auth.list_sessions(config, doomed)
      refute Enum.any?(page, &(&1.reference_number == doomed.reference_number))
    end
  end
end
