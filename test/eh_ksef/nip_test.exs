defmodule EhKsef.NipTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  doctest EhKsef.Nip

  describe "valid?/1" do
    test "accepts NIPs with a correct check digit" do
      # Each verified against the weighted checksum independently.
      for nip <- ["5265877635", "7010001341", "5260250995"] do
        assert EhKsef.Nip.valid?(nip), "#{nip} should be valid"
      end
    end

    test "rejects a wrong check digit" do
      refute EhKsef.Nip.valid?("5265877636")
    end

    test "rejects wrong lengths, separators and non-digits" do
      for value <- ["", "12345", "52658776350", "526-587-76-35", "PL5265877635", "abcdefghij"] do
        refute EhKsef.Nip.valid?(value), "#{inspect(value)} should be rejected"
      end
    end

    test "rejects non-binaries rather than raising" do
      for value <- [nil, 5_265_877_635, :nip, ["5265877635"]] do
        refute EhKsef.Nip.valid?(value)
      end
    end
  end

  describe "normalize/1 and cast/1" do
    test "strips separators and a PL prefix" do
      assert EhKsef.Nip.normalize("526-587-76-35") == "5265877635"
      assert EhKsef.Nip.normalize("PL 526 587 76 35") == "5265877635"
      assert EhKsef.Nip.normalize("pl5265877635") == "5265877635"
    end

    test "cast validates what it normalizes" do
      assert EhKsef.Nip.cast("PL 526-587-76-35") == {:ok, "5265877635"}
      assert EhKsef.Nip.cast("526-587-76-36") == :error
    end
  end

  describe "check_digit/1" do
    test "computes the digit that completes a NIP" do
      assert EhKsef.Nip.check_digit("526587763") == {:ok, 5}
    end

    test "reports prefixes that no NIP can start with" do
      # A checksum remainder of 10 has no representable check digit.
      unrepresentable =
        Enum.find(100_000_000..100_001_000, fn n ->
          EhKsef.Nip.check_digit(Integer.to_string(n)) == :error
        end)

      assert unrepresentable, "expected at least one prefix with no valid check digit"
    end

    test "rejects anything that is not nine digits" do
      for value <- ["12345", "1234567890", "abcdefghi"] do
        assert EhKsef.Nip.check_digit(value) == :error
      end
    end
  end

  property "check_digit/1 and valid?/1 agree" do
    nine_digits =
      StreamData.list_of(StreamData.integer(0..9), length: 9)
      |> StreamData.map(&Enum.map_join(&1, fn digit -> Integer.to_string(digit) end))

    check all(digits <- nine_digits) do
      case EhKsef.Nip.check_digit(digits) do
        {:ok, check} -> assert EhKsef.Nip.valid?(digits <> Integer.to_string(check))
        :error -> assert Enum.all?(0..9, &refute_valid(digits, &1))
      end
    end
  end

  defp refute_valid(digits, check) do
    refute EhKsef.Nip.valid?(digits <> Integer.to_string(check))
    true
  end
end
