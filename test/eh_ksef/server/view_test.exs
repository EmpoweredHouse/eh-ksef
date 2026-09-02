defmodule EhKsef.Server.ViewTest do
  use ExUnit.Case, async: true

  alias EhKsef.Server.View

  doctest EhKsef.Server.View

  describe "key/1" do
    test "folds snake_case to camelCase and drops the boolean question mark" do
      assert View.key(:ksef_number) == "ksefNumber"
      assert View.key(:permanent_storage_hwm_date) == "permanentStorageHwmDate"
      assert View.key(:can_request?) == "canRequest"
      assert View.key(:self_invoicing?) == "selfInvoicing"
      assert View.key(:has_attachment?) == "hasAttachment"
      assert View.key(:nip) == "nip"
    end

    test "is idempotent, so a hand-built camelCase map survives rendering" do
      for key <- ~w(hasMore ksefNumber referenceNumber nip) do
        assert View.key(key) == key
        assert key |> View.key() |> View.key() == key
      end
    end
  end

  describe "render/1" do
    test "walks nested maps and lists" do
      rendered =
        View.render(%{
          reference_number: "20260901-EX-ABC",
          parts: [%{ordinal: 1, encrypted_hash: "abc"}, %{ordinal: 2, encrypted_hash: "def"}]
        })

      assert %{
               "referenceNumber" => "20260901-EX-ABC",
               "parts" => [
                 %{"ordinal" => 1, "encryptedHash" => "abc"},
                 %{"ordinal" => 2, "encryptedHash" => "def"}
               ]
             } = rendered
    end

    test "leaves timestamps and decimals for Jason to encode" do
      at = ~U[2026-09-01 10:00:00Z]
      amount = Decimal.new("1234.56")

      assert View.render(%{issued_at: at, net_amount: amount}) ==
               %{"issuedAt" => at, "netAmount" => amount}
    end

    test "renders nested structs" do
      assert View.render(%{context: EhKsef.Context.nip("5265877635")}) ==
               %{"context" => %{"type" => :nip, "value" => "5265877635"}}
    end

    test "passes scalars and nil through" do
      assert View.render(nil) == nil
      assert View.render("text") == "text"
      assert View.render(42) == 42
      assert View.render([1, 2, 3]) == [1, 2, 3]
    end

    test "renders every field of the structs the service serves" do
      # A struct gaining a field must not gain a snake_case JSON key by default.
      for struct <- [
            %EhKsef.Invoices.Page{},
            %EhKsef.Invoices.Metadata{ksef_number: "5265877635-20260901-01ABCDEF1234-7A"},
            %EhKsef.Certificates.Limits{
              can_request?: true,
              enrollment: %{remaining: 8, limit: 10},
              certificate: %{remaining: 2, limit: 3}
            },
            %EhKsef.Invoices.Export{reference_number: "20260901-EX-ABC"}
          ] do
        for {key, _value} <- View.render(struct) do
          refute String.contains?(key, "_"), "#{inspect(struct.__struct__)}: #{key}"
          refute String.ends_with?(key, "?"), "#{inspect(struct.__struct__)}: #{key}"
        end
      end
    end

    test "amounts encode as JSON strings, never as rounded floats" do
      # Jason renders Decimal via its own encoder. A float here would silently lose
      # precision on money.
      json =
        %EhKsef.Invoices.Metadata{ksef_number: "n", net_amount: Decimal.new("1234.56")}
        |> View.render()
        |> Jason.encode!()

      assert Jason.decode!(json)["netAmount"] == "1234.56"
    end
  end
end
