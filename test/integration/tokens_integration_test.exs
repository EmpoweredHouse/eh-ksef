defmodule EhKsef.TokensIntegrationTest do
  @moduledoc """
  KSeF token management against the real TEST environment.

  The test that matters here closes the circle: generate a token from a
  signature-authenticated session, wait for KSeF to activate it, then **use it to
  authenticate** and confirm the resulting session can actually do something. That
  exercises both `EhKsef.Tokens` and the RSA-OAEP sealing in
  `EhKsef.Credential.KsefToken`, which no unit test can prove correct — a wrong
  padding or a wrong timestamp is only refused by the server.

  It also pins down a behaviour where the documentation and the server disagree.
  The Ministry's guide says a token may only be generated after authenticating
  with a signature; measured here, a token-authenticated session carrying
  `:credentials_manage` creates one successfully. The test records what the server
  actually does, so a future change of heart shows up as a failure.
  """

  use EhKsef.IntegrationCase

  alias EhKsef.Tokens
  alias EhKsef.Tokens.Token

  @moduletag timeout: :timer.minutes(15)

  setup_all %{config: config, nip: nip} do
    {session, ^nip} = authenticate!(config, nip)

    {:ok, session: session}
  end

  describe "the token lifecycle" do
    test "generate, activate, authenticate with it, then revoke",
         %{config: config, session: session, nip: nip} do
      description = "eh_ksef E2E #{System.unique_integer([:positive])}"

      assert {:ok, generated} =
               Tokens.generate(config, session,
                 permissions: [:invoice_read, :invoice_write],
                 description: description
               )

      assert is_binary(generated.reference_number)
      assert is_binary(generated.token)
      # The secret must not be recoverable from a log line.
      refute inspect(generated) =~ generated.token

      on_exit(fn -> Tokens.revoke(config, session, generated.reference_number) end)

      # A fresh token is :pending and is refused until KSeF activates it.
      assert {:ok, token} =
               Tokens.await(config, session, generated,
                 timeout: :timer.minutes(5),
                 interval: 3_000
               )

      assert Token.usable?(token),
             "token settled as #{inspect(token.status)}: #{inspect(token.status_details)}"

      assert token.description == description
      assert Enum.sort(token.permissions) == [:invoice_read, :invoice_write]
      assert token.context == %{type: :nip, value: nip}

      # The circle: authenticate with the token this library just created.
      credential = EhKsef.Tokens.Generated.to_credential(generated, nip: nip)

      assert {:ok, token_session} = EhKsef.Auth.authenticate(config, credential)
      on_exit(fn -> EhKsef.Auth.revoke_current_session(config, token_session) end)

      assert is_binary(token_session.access_token)

      # And the session works: InvoiceRead was among the permissions granted.
      assert {:ok, _page} =
               EhKsef.Invoices.query_metadata(config, token_session,
                 subject_type: :subject1,
                 date_type: :invoicing,
                 date_from: DateTime.add(DateTime.utc_now(), -1, :hour)
               )

      # Revoking is permanent.
      assert :ok = Tokens.revoke(config, session, generated.reference_number)

      revoked =
        await!(
          fn -> Tokens.status(config, session, generated.reference_number) end,
          fn token -> token.status in [:revoked, :revoking] end,
          timeout: :timer.minutes(3),
          interval: 3_000
        )

      assert revoked.status in [:revoked, :revoking]
      refute Token.usable?(revoked)
    end
  end

  describe "listing" do
    test "finds a token by description and pages with a continuation token",
         %{config: config, session: session} do
      description = "eh_ksef list #{System.unique_integer([:positive])}"

      assert {:ok, generated} =
               Tokens.generate(config, session,
                 permissions: [:invoice_read],
                 description: description
               )

      on_exit(fn -> Tokens.revoke(config, session, generated.reference_number) end)

      assert {:ok, page} = Tokens.list(config, session, description: description)

      assert found = Enum.find(page, &(&1.reference_number == generated.reference_number))
      assert found.description == description

      # pageSize is honoured, and paging uses the header rather than an offset.
      # pageSize starts at 10 on this endpoint; 1 is refused with code 21405.
      assert {:error, %Error{kind: :validation}} = Tokens.list(config, session, page_size: 1)

      assert {:ok, small} = Tokens.list(config, session, page_size: 10)
      assert Enum.count(small) <= 10

      if EhKsef.Tokens.TokenList.has_more?(small) do
        assert {:ok, next} =
                 Tokens.list(config, session,
                   page_size: 10,
                   continuation_token: small.continuation_token
                 )

        # A second page must not repeat the first, which is what an ignored
        # pageOffset would have produced.
        first_refs = MapSet.new(small, & &1.reference_number)
        next_refs = MapSet.new(next, & &1.reference_number)

        assert MapSet.disjoint?(first_refs, next_refs)
      end
    end

    test "filters by status", %{config: config, session: session} do
      assert {:ok, page} = Tokens.list(config, session, status: :active)

      assert Enum.all?(page, &(&1.status == :active))
    end
  end

  describe "where the documentation and the server disagree" do
    test "a token with :credentials_manage can create another token, despite the guide",
         %{config: config, session: session, nip: nip} do
      # The Ministry's guide says generating a token requires XAdES
      # authentication. It is not enforced. Recorded here so the library's
      # documentation stays honest, and so a change is noticed.
      assert {:ok, generated} =
               Tokens.generate(config, session,
                 permissions: [:invoice_read, :credentials_manage],
                 description: "eh_ksef restriction #{System.unique_integer([:positive])}"
               )

      on_exit(fn -> Tokens.revoke(config, session, generated.reference_number) end)

      assert {:ok, token} =
               Tokens.await(config, session, generated,
                 timeout: :timer.minutes(5),
                 interval: 3_000
               )

      assert Token.usable?(token), "token settled as #{inspect(token.status)}"

      credential = EhKsef.Tokens.Generated.to_credential(generated, nip: nip)
      assert {:ok, token_session} = EhKsef.Auth.authenticate(config, credential)
      on_exit(fn -> EhKsef.Auth.revoke_current_session(config, token_session) end)

      assert {:ok, second} =
               Tokens.generate(config, token_session,
                 permissions: [:invoice_read],
                 description: "eh_ksef from-token #{System.unique_integer([:positive])}"
               )

      on_exit(fn -> Tokens.revoke(config, session, second.reference_number) end)

      assert is_binary(second.token),
             "the guide says a token session cannot mint a token; if this now fails, " <>
               "KSeF has started enforcing it and EhKsef.Tokens' moduledoc should be updated"
    end
  end
end
