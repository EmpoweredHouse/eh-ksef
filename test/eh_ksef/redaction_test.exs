defmodule EhKsef.RedactionTest do
  @moduledoc """
  Every struct in this library that holds a live credential must keep it out of
  `inspect/2`, because that is what reaches logs, crash dumps, error trackers and
  IEx history.

  This is a security property, so it is tested rather than assumed.
  """

  use ExUnit.Case, async: true

  @access_token "ACCESS-TOKEN-SECRET-VALUE"
  @refresh_token "REFRESH-TOKEN-SECRET-VALUE"
  @ksef_token "KSEF-TOKEN-SECRET-VALUE"
  @auth_token "AUTH-TOKEN-SECRET-VALUE"

  test "EhKsef.Session hides both tokens" do
    session = %EhKsef.Session{
      access_token: @access_token,
      refresh_token: @refresh_token,
      context: EhKsef.Context.nip("5265877635")
    }

    inspected = inspect(session)

    refute inspected =~ @access_token
    refute inspected =~ @refresh_token
    assert inspected =~ "redacted"
    # Non-secret context is still visible, which is the point of a custom inspect.
    assert inspected =~ "5265877635"
  end

  test "EhKsef.Session shows no refresh token when there is none" do
    inspected = inspect(%EhKsef.Session{access_token: @access_token})

    refute inspected =~ @access_token
    assert inspected =~ "refresh_token: nil"
  end

  test "EhKsef.Auth.Operation hides the temporary token" do
    operation = %EhKsef.Auth.Operation{reference_number: "20260901-AU-ABC", token: @auth_token}

    inspected = inspect(operation)

    refute inspected =~ @auth_token
    assert inspected =~ "20260901-AU-ABC"
  end

  test "EhKsef.Credential.KsefToken hides the token" do
    credential = EhKsef.Credential.KsefToken.new(nip: "5265877635", token: @ksef_token)

    refute inspect(credential) =~ @ksef_token
  end

  test "EhKsef.Credential.Certificate hides the private key" do
    key = X509.PrivateKey.new_ec(:secp256r1)
    certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Test")

    credential =
      EhKsef.Credential.Certificate.new(nip: "5265877635", key: key, certificate: certificate)

    inspected = inspect(credential)

    refute inspected =~ "ECPrivateKey"
    assert inspected =~ "redacted"
  end

  test "EhKsef.Crypto.Encryption hides the symmetric key" do
    encryption = %EhKsef.Crypto.Encryption{
      key: "SYMMETRIC-KEY-SECRET-32-BYTES!!!",
      iv: <<0::128>>,
      encrypted_key: "sealed"
    }

    refute inspect(encryption) =~ "SYMMETRIC-KEY-SECRET"
  end

  test "an export's key stays hidden, though the export carries one now" do
    # The AES key rides on the export so it cannot be lost, which also means it
    # reaches every log line that inspects one.
    export = %EhKsef.Invoices.Export{
      reference_number: "20260901-EX-ABC",
      encryption: %EhKsef.Crypto.Encryption{
        key: "SYMMETRIC-KEY-SECRET-32-BYTES!!!",
        iv: <<0::128>>,
        encrypted_key: "sealed"
      }
    }

    inspected = inspect(export)

    refute inspected =~ "SYMMETRIC-KEY-SECRET"
    assert inspected =~ "redacted"
    assert inspected =~ "20260901-EX-ABC"
  end

  test "a batch package's key stays hidden" do
    package = %EhKsef.Sending.Package{
      encryption: %EhKsef.Crypto.Encryption{
        key: "SYMMETRIC-KEY-SECRET-32-BYTES!!!",
        iv: <<0::128>>,
        encrypted_key: "sealed"
      },
      size: 10,
      hash: "abc="
    }

    refute inspect(package) =~ "SYMMETRIC-KEY-SECRET"
  end

  test "a sending session's key stays hidden" do
    sending = %EhKsef.Sending.Session{
      mode: :interactive,
      reference_number: "20260901-SE-ABC",
      encryption: %EhKsef.Crypto.Encryption{
        key: "SYMMETRIC-KEY-SECRET-32-BYTES!!!",
        iv: <<0::128>>,
        encrypted_key: "sealed"
      }
    }

    refute inspect(sending) =~ "SYMMETRIC-KEY-SECRET"
  end

  test "EhKsef.Tokens.Generated hides the token it returns once" do
    # This struct is the only place a freshly generated token's secret ever
    # appears, which makes leaking it through inspect/2 unrecoverable: KSeF will
    # not show it again.
    generated = %EhKsef.Tokens.Generated{
      reference_number: "20260901-TK-ABC",
      token: @ksef_token
    }

    inspected = inspect(generated)

    refute inspected =~ @ksef_token
    assert inspected =~ "20260901-TK-ABC"
  end

  test "secrets stay hidden when nested inside other structures" do
    # Inspect protocol dispatch is what makes this hold at any depth; a plain
    # `Map.drop` in one function would not.
    session = %EhKsef.Session{access_token: @access_token, refresh_token: @refresh_token}

    nested = inspect(%{sessions: [session], meta: %{count: 1}})

    refute nested =~ @access_token
    refute nested =~ @refresh_token
  end

  test "an exception carrying a session does not leak it" do
    session = %EhKsef.Session{access_token: @access_token}
    error = EhKsef.Error.new(:api, "failed", raw: %{session: session})

    refute inspect(error) =~ @access_token
  end
end
