defmodule EhKsef.UnknownWordsTest do
  # A word KSeF adds must not decode to `nil`: an unknown status read as "no status" passes
  # a revoked certificate for a usable one. Every decoder here keeps it as
  # `{:unknown, word}`, and knows every word KSeF's API declares today.
  use ExUnit.Case, async: true

  alias EhKsef.Auth.SessionInfo
  alias EhKsef.Certificates.Certificate
  alias EhKsef.Invoices.Metadata
  alias EhKsef.Tokens.Token

  @declared "priv/openapi/ksef-v2.json"
            |> File.read!()
            |> Jason.decode!()
            |> get_in(["components", "schemas"])

  defp declared(schema), do: Map.fetch!(@declared, schema)["enum"]

  defp certificate(fields),
    do: Certificate.from_metadata(Map.merge(%{"certificateSerialNumber" => "01AB"}, fields))

  defp metadata(fields), do: Metadata.from_api(Map.merge(%{"ksefNumber" => "x"}, fields))

  defp token(fields), do: Token.from_api(Map.merge(%{"referenceNumber" => "t"}, fields))

  describe "a certificate" do
    test "keeps a status, a type and a subject kind it does not know as KSeF's word" do
      {:ok, certificate} =
        certificate(%{
          "status" => "Suspended",
          "type" => "Signing",
          "subjectIdentifier" => %{"type" => "Regon", "value" => "123"}
        })

      assert certificate.status == {:unknown, "Suspended"}
      assert certificate.type == {:unknown, "Signing"}
      assert certificate.subject_identifier == %{type: {:unknown, "Regon"}, value: "123"}
    end

    test "is nil only where KSeF sent nothing" do
      {:ok, certificate} = certificate(%{})
      assert {certificate.status, certificate.type} == {nil, nil}

      {:ok, retrieved} =
        Certificate.from_retrieval(%{"certificateSerialNumber" => "01", "certificateType" => "X"})

      assert retrieved.type == {:unknown, "X"}
    end

    test "knows every status, type and subject kind KSeF declares" do
      for word <- declared("CertificateListItemStatus") do
        assert {:ok, %{status: status}} = certificate(%{"status" => word})
        assert is_atom(status) and status != nil, word
        assert Certificate.status_param(status) == word
      end

      for word <- declared("KsefCertificateType") do
        assert {:ok, %{type: type}} = certificate(%{"type" => word})
        assert is_atom(type) and type != nil, word
        assert Certificate.type_param(type) == word
      end

      for word <- declared("CertificateSubjectIdentifierType") do
        assert {:ok, %{subject_identifier: %{type: type}}} =
                 certificate(%{"subjectIdentifier" => %{"type" => word, "value" => "1"}})

        assert is_atom(type) and type != nil, word
      end
    end
  end

  describe "invoice metadata" do
    test "keeps a buyer's identifier kind and an invoicing mode it does not know" do
      {:ok, metadata} =
        metadata(%{
          "invoicingMode" => "Hybrid",
          "buyer" => %{"identifier" => %{"type" => "Regon", "value" => "1"}, "name" => "B"}
        })

      assert metadata.invoicing_mode == {:unknown, "Hybrid"}
      assert metadata.buyer.identifier_type == {:unknown, "Regon"}
    end

    test "is nil only where KSeF sent nothing" do
      {:ok, metadata} = metadata(%{"buyer" => %{"name" => "B"}})
      assert {metadata.invoicing_mode, metadata.buyer.identifier_type} == {nil, nil}
    end

    test "knows every identifier kind and invoicing mode KSeF declares" do
      for word <- declared("BuyerIdentifierType") do
        {:ok, metadata} = metadata(%{"buyer" => %{"identifier" => %{"type" => word}}})
        assert is_atom(metadata.buyer.identifier_type), word
      end

      for word <- declared("InvoicingMode") do
        {:ok, metadata} = metadata(%{"invoicingMode" => word})
        assert is_atom(metadata.invoicing_mode) and metadata.invoicing_mode != nil, word
      end
    end
  end

  describe "a token" do
    test "keeps a status, a permission and an identifier kind it does not know" do
      {:ok, token} =
        token(%{
          "status" => "Suspended",
          "requestedPermissions" => ["InvoiceRead", "VatUeManage"],
          "authorIdentifier" => %{"type" => "Regon", "value" => "1"}
        })

      assert token.status == {:unknown, "Suspended"}
      assert token.permissions == [:invoice_read, {:unknown, "VatUeManage"}]
      assert token.author == %{type: {:unknown, "Regon"}, value: "1"}
      refute Token.usable?(token)
    end

    test "knows every status, permission and identifier kind KSeF declares" do
      for word <- declared("AuthenticationTokenStatus") do
        {:ok, token} = token(%{"status" => word})
        assert Token.status_param(token.status) == word
      end

      {:ok, token} = token(%{"requestedPermissions" => declared("TokenPermissionType")})

      assert Enum.map(token.permissions, &Token.permission_param/1) ==
               declared("TokenPermissionType")

      for {field, schema} <- [
            {"authorIdentifier", "TokenAuthorIdentifierType"},
            {"contextIdentifier", "TokenContextIdentifierType"}
          ],
          word <- declared(schema) do
        {:ok, token} = token(%{field => %{"type" => word, "value" => "1"}})
        subject = if field == "authorIdentifier", do: token.author, else: token.context
        assert is_atom(subject.type), "#{schema}: #{word}"
      end
    end
  end

  describe "an authentication session" do
    test "keeps a method it does not know, and has none when KSeF sent none" do
      assert SessionInfo.from_api(%{"authenticationMethod" => "Mobywatel"}).method ==
               {:unknown, "Mobywatel"}

      assert SessionInfo.from_api(%{}).method == nil
    end

    test "knows every method KSeF declares" do
      for word <- declared("AuthenticationMethod") do
        assert is_atom(SessionInfo.from_api(%{"authenticationMethod" => word}).method), word
      end
    end
  end
end
