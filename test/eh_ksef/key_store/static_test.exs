defmodule EhKsef.KeyStore.StaticTest do
  use ExUnit.Case, async: true

  doctest EhKsef.KeyStore.Static

  alias EhKsef.KeyStore.Static

  setup do
    {:ok, config: EhKsef.Config.new(environment: :test, key_store: Static)}
  end

  test "serves a certificate matching the requested usage", %{config: config} do
    symmetric = Static.self_signed!(:symmetric_key_encryption)
    token = Static.self_signed!(:ksef_token_encryption)
    :ok = Static.put_certificates([symmetric, token])

    assert {:ok, found} = EhKsef.KeyStore.fetch(config, :ksef_token_encryption)
    assert found.public_key_id == token.public_key_id
  end

  test "explains how to configure itself when nothing matches", %{config: config} do
    :ok = Static.put_certificates([])

    assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
             EhKsef.KeyStore.fetch(config, :symmetric_key_encryption)

    assert message =~ "put_certificates/1"
  end

  test "certificates are process-local, so async tests do not collide" do
    certificate = Static.self_signed!(:symmetric_key_encryption)
    :ok = Static.put_certificates([certificate])

    task = Task.async(fn -> Static.certificates() end)

    assert Task.await(task) == []
    assert Static.certificates() == [certificate]
  end

  test "self_signed/2 returns a usable key pair" do
    {certificate, private_key} = Static.self_signed(:symmetric_key_encryption)

    sealed =
      :public_key.encrypt_public("secret", certificate.public_key,
        rsa_padding: :rsa_pkcs1_oaep_padding,
        rsa_oaep_md: :sha256,
        rsa_mgf1_md: :sha256
      )

    assert :public_key.decrypt_private(sealed, private_key,
             rsa_padding: :rsa_pkcs1_oaep_padding,
             rsa_oaep_md: :sha256,
             rsa_mgf1_md: :sha256
           ) == "secret"
  end
end
