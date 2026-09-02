defmodule EhKsef.Crypto.DefaultTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  doctest EhKsef.Crypto.Default
  doctest EhKsef.Crypto.Encryption

  alias EhKsef.Crypto.{Default, Encryption}
  alias EhKsef.KeyStore.{Certificate, Static}

  @key <<0::256>>
  @iv <<0::128>>

  describe "PKCS#7 padding" do
    test "always appends between 1 and 16 bytes" do
      for size <- 0..40 do
        padded = Default.pad(:binary.copy(<<0>>, size))
        added = byte_size(padded) - size

        assert added in 1..16
        assert rem(byte_size(padded), 16) == 0
      end
    end

    test "appends a whole block when the input already aligns" do
      # Omitting this block would make the padding ambiguous on decryption.
      assert byte_size(Default.pad(:binary.copy(<<7>>, 16))) == 32
      assert Default.pad(:binary.copy(<<7>>, 16)) |> :binary.last() == 16
    end

    test "rejects padding whose bytes disagree with the length byte" do
      # Last byte says "3 bytes of padding" but the other two are wrong.
      forged = :binary.copy(<<0>>, 13) <> <<9, 9, 3>>

      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.unpad(forged)
    end

    test "rejects a zero padding length" do
      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.unpad(:binary.copy(<<0>>, 16))
    end

    test "rejects input shorter than one block" do
      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.unpad(<<1, 2, 3>>)
    end

    property "unpad reverses pad for any payload" do
      check all(payload <- binary()) do
        assert {:ok, ^payload} = payload |> Default.pad() |> Default.unpad()
      end
    end
  end

  describe "AES-256-CBC round trip" do
    property "decrypt reverses encrypt for any payload, key and IV" do
      check all(
              payload <- binary(),
              key <- binary(length: 32),
              iv <- binary(length: 16)
            ) do
        assert {:ok, ciphertext} = Default.encrypt(payload, key, iv)
        assert rem(byte_size(ciphertext), 16) == 0
        assert {:ok, ^payload} = Default.decrypt(ciphertext, key, iv)
      end
    end

    test "accepts iodata" do
      assert {:ok, ciphertext} = Default.encrypt(["<Faktura>", "</Faktura>"], @key, @iv)
      assert {:ok, "<Faktura></Faktura>"} = Default.decrypt(ciphertext, @key, @iv)
    end

    test "a wrong key surfaces as an error rather than silent garbage" do
      {:ok, ciphertext} = Default.encrypt("sensitive", @key, @iv)

      assert {:error, %EhKsef.Error{kind: :crypto}} =
               Default.decrypt(ciphertext, :binary.copy(<<1>>, 32), @iv)
    end

    test "rejects a key or IV of the wrong size" do
      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.encrypt("x", <<0::128>>, @iv)
      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.encrypt("x", @key, <<0::64>>)
      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.decrypt("x", <<0::128>>, @iv)
    end

    test "rejects ciphertext that is not a whole number of blocks" do
      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               Default.decrypt(:binary.copy(<<0>>, 17), @key, @iv)

      assert message =~ "not a multiple"
    end

    test "rejects empty ciphertext" do
      assert {:error, %EhKsef.Error{kind: :crypto}} = Default.decrypt("", @key, @iv)
    end
  end

  describe "generate_encryption/1" do
    setup do
      {certificate, private_key} = Static.self_signed(:symmetric_key_encryption)
      {:ok, certificate: certificate, private_key: private_key}
    end

    test "produces a 256-bit key and 128-bit IV", %{certificate: certificate} do
      assert {:ok, %Encryption{} = encryption} = Default.generate_encryption(certificate)

      assert byte_size(encryption.key) == 32
      assert byte_size(encryption.iv) == 16
      assert encryption.public_key_id == certificate.public_key_id
    end

    test "seals the key so only the holder of the private key can unwrap it",
         %{certificate: certificate, private_key: private_key} do
      assert {:ok, encryption} = Default.generate_encryption(certificate)

      unwrapped =
        :public_key.decrypt_private(encryption.encrypted_key, private_key,
          rsa_padding: :rsa_pkcs1_oaep_padding,
          rsa_oaep_md: :sha256,
          rsa_mgf1_md: :sha256
        )

      assert unwrapped == encryption.key
    end

    test "generates fresh material on every call", %{certificate: certificate} do
      assert {:ok, first} = Default.generate_encryption(certificate)
      assert {:ok, second} = Default.generate_encryption(certificate)

      refute first.key == second.key
      refute first.iv == second.iv
    end

    test "refuses a certificate published for a different usage" do
      token_certificate = Static.self_signed!(:ksef_token_encryption)

      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               Default.generate_encryption(token_certificate)

      assert message =~ "cannot be used for :symmetric_key_encryption"
    end
  end

  describe "encrypt_ksef_token/3" do
    setup do
      {certificate, private_key} = Static.self_signed(:ksef_token_encryption)
      {:ok, certificate: certificate, private_key: private_key}
    end

    test "seals token and timestamp joined by a pipe",
         %{certificate: certificate, private_key: private_key} do
      assert {:ok, sealed} =
               Default.encrypt_ksef_token("20260901-TK-ABC", 1_756_704_000_000, certificate)

      unwrapped =
        :public_key.decrypt_private(sealed, private_key,
          rsa_padding: :rsa_pkcs1_oaep_padding,
          rsa_oaep_md: :sha256,
          rsa_mgf1_md: :sha256
        )

      assert unwrapped == "20260901-TK-ABC|1756704000000"
    end

    test "refuses the symmetric-key certificate, which is a different key pair" do
      symmetric = Static.self_signed!(:symmetric_key_encryption)

      assert {:error, %EhKsef.Error{kind: :crypto}} =
               Default.encrypt_ksef_token("token", 1, symmetric)
    end
  end

  describe "file_metadata/1" do
    test "reports size in bytes and a Base64 SHA-256 digest" do
      assert %{hash: hash, size: 5} = Default.file_metadata("hello")
      assert Base.decode64!(hash) == :crypto.hash(:sha256, "hello")
    end

    test "counts bytes, not characters" do
      assert %{size: 2} = Default.file_metadata("ó")
    end
  end

  describe "Encryption" do
    test "to_params sends only what KSeF needs, never the raw key" do
      encryption = %Encryption{
        key: :binary.copy(<<7>>, 32),
        iv: :binary.copy(<<1>>, 16),
        encrypted_key: "sealed",
        public_key_id: "kid"
      }

      params = Encryption.to_params(encryption)

      assert Map.keys(params) |> Enum.sort() ==
               ["encryptedSymmetricKey", "initializationVector", "publicKeyId"]

      refute params |> Map.values() |> Enum.any?(&(&1 == encryption.key))
    end

    test "omits publicKeyId when unknown" do
      encryption = %Encryption{key: @key, iv: @iv, encrypted_key: "sealed"}

      refute Map.has_key?(Encryption.to_params(encryption), "publicKeyId")
    end

    test "inspect redacts the symmetric key" do
      encryption = %Encryption{
        key: "SUPER-SECRET-KEY-MATERIAL-32-BYT",
        iv: @iv,
        encrypted_key: "x"
      }

      inspected = inspect(encryption)

      refute inspected =~ "SUPER-SECRET"
      assert inspected =~ "redacted"
    end
  end

  describe "Certificate" do
    doctest EhKsef.KeyStore.Certificate

    test "from_api rejects a publicKeyId that disagrees with the certificate" do
      certificate = Static.self_signed!(:symmetric_key_encryption)

      entry = %{
        "certificate" => Base.encode64(certificate.certificate_der),
        "certificateId" => certificate.certificate_id,
        "publicKeyId" => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "validFrom" => "2025-09-29T06:03:19+00:00",
        "validTo" => "2027-09-29T06:03:18+00:00",
        "usage" => ["SymmetricKeyEncryption"]
      }

      assert {:error, %EhKsef.Error{kind: :crypto, message: message}} =
               Certificate.from_api(entry)

      assert message =~ "publicKeyId mismatch"
    end

    test "from_api decodes a well-formed entry" do
      source = Static.self_signed!(:ksef_token_encryption)

      entry = %{
        "certificate" => Base.encode64(source.certificate_der),
        "certificateId" => source.certificate_id,
        "publicKeyId" => source.public_key_id,
        "validFrom" => "2025-09-29T06:03:19+00:00",
        "validTo" => "2027-09-29T06:03:18+00:00",
        "usage" => ["KsefTokenEncryption"]
      }

      assert {:ok, certificate} = Certificate.from_api(entry)
      assert certificate.usages == [:ksef_token_encryption]
      assert certificate.valid_from == ~U[2025-09-29 06:03:19Z]
      assert certificate.public_key_id == source.public_key_id
    end

    test "from_api reports malformed input rather than raising" do
      assert {:error, %EhKsef.Error{}} = Certificate.from_api(%{"certificate" => "not base64!!"})
      assert {:error, %EhKsef.Error{}} = Certificate.from_api(%{})

      assert {:error, %EhKsef.Error{}} =
               Certificate.from_api(%{"certificate" => Base.encode64("not a certificate")})
    end

    test "ignores usages it does not recognize" do
      source = Static.self_signed!(:symmetric_key_encryption)

      entry = %{
        "certificate" => Base.encode64(source.certificate_der),
        "publicKeyId" => source.public_key_id,
        "validFrom" => "2025-09-29T06:03:19+00:00",
        "validTo" => "2027-09-29T06:03:18+00:00",
        "usage" => ["SymmetricKeyEncryption", "SomethingNew"]
      }

      assert {:ok, %Certificate{usages: [:symmetric_key_encryption]}} =
               Certificate.from_api(entry)
    end
  end
end
