defmodule EhKsef.Nip do
  @moduledoc """
  Validation and formatting for the Polish tax identification number (NIP).

  A NIP is ten digits, the last of which is a weighted checksum of the first nine.
  Checking it locally is worth doing before any call that carries one: KSeF
  rejects a malformed NIP with a Polish-language error, and the round trip costs a
  request against your rate limit to learn something arithmetic settles for free.

  ## Checksum

  Digits one through nine are weighted by `6, 5, 7, 2, 3, 4, 5, 6, 7`; the sum
  modulo 11 must equal the tenth digit. A remainder of 10 makes the number
  unusable, so no valid NIP produces one.

  ## Reference

    * [Numer Identyfikacji Podatkowej](https://www.podatki.gov.pl/) (Ministry of Finance)
  """

  @weights [6, 5, 7, 2, 3, 4, 5, 6, 7]

  @doc """
  Whether the value is a well-formed NIP with a correct checksum.

  Separators are not accepted — normalize with `normalize/1` first if your input
  may carry them.

  ## Examples

      iex> EhKsef.Nip.valid?("5265877635")
      true

      iex> EhKsef.Nip.valid?("5265877636")
      false

      iex> EhKsef.Nip.valid?("526-587-76-35")
      false

      iex> EhKsef.Nip.valid?("12345")
      false
  """
  @spec valid?(term()) :: boolean()
  def valid?(value) when is_binary(value) do
    if String.match?(value, ~r/\A\d{10}\z/) do
      {check, body} = value |> String.to_charlist() |> List.pop_at(9)

      checksum(body) == check - ?0
    else
      false
    end
  end

  def valid?(_value), do: false

  @doc """
  Strips spaces, hyphens and a leading `PL` country prefix.

  Returns the digits only, whether or not they form a valid NIP — pair it with
  `valid?/1`.

  ## Examples

      iex> EhKsef.Nip.normalize("526-587-76-35")
      "5265877635"

      iex> EhKsef.Nip.normalize("PL 5265877635")
      "5265877635"

      iex> EhKsef.Nip.normalize("5265877635")
      "5265877635"
  """
  @spec normalize(String.t()) :: String.t()
  def normalize(value) when is_binary(value) do
    value
    |> String.upcase()
    |> String.replace(~r/\s|-/u, "")
    |> String.replace_prefix("PL", "")
  end

  @doc """
  Normalizes and validates in one step.

  ## Examples

      iex> EhKsef.Nip.cast("PL 526-587-76-35")
      {:ok, "5265877635"}

      iex> EhKsef.Nip.cast("5265877636")
      :error
  """
  @spec cast(String.t()) :: {:ok, EhKsef.Types.nip()} | :error
  def cast(value) when is_binary(value) do
    normalized = normalize(value)

    if valid?(normalized), do: {:ok, normalized}, else: :error
  end

  @doc """
  Formats a NIP for display as `526-587-76-35`.

  ## Examples

      iex> EhKsef.Nip.format("5265877635")
      "526-587-76-35"
  """
  @spec format(EhKsef.Types.nip()) :: String.t()
  def format(<<a::binary-3, b::binary-3, c::binary-2, d::binary-2>>), do: "#{a}-#{b}-#{c}-#{d}"

  @doc """
  Returns the check digit for the first nine digits of a NIP.

  Returns `:error` when the digits produce a remainder of 10, which has no valid
  check digit — such a prefix cannot begin any NIP.

  ## Examples

      iex> EhKsef.Nip.check_digit("526587763")
      {:ok, 5}

      iex> EhKsef.Nip.check_digit("12345")
      :error
  """
  @spec check_digit(String.t()) :: {:ok, 0..9} | :error
  def check_digit(<<digits::binary-9>>) do
    if String.match?(digits, ~r/\A\d{9}\z/) do
      case checksum(String.to_charlist(digits)) do
        10 -> :error
        check -> {:ok, check}
      end
    else
      :error
    end
  end

  def check_digit(_digits), do: :error

  @spec checksum(charlist()) :: 0..10
  defp checksum(digits) do
    digits
    |> Enum.zip(@weights)
    |> Enum.map(fn {digit, weight} -> (digit - ?0) * weight end)
    |> Enum.sum()
    |> rem(11)
  end
end
