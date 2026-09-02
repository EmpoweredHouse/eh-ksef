defmodule EhKsef.Invoice.Number do
  @moduledoc """
  Validating KSeF invoice numbers.

  A KSeF number identifies an invoice within the system and is assigned on
  acceptance. Its format is:

      1234567890-20260901-01ABCDEF1234-7A
      └────┬───┘ └───┬──┘ └─────┬────┘ └┬┘
       issuer NIP   date    unique part  checksum

    * **issuer NIP** — ten digits.
    * **date** — `YYYYMMDD`, the date KSeF accepted it. Validated as a real
      calendar date, so `20260231` is rejected.
    * **unique part** — twelve uppercase hex characters.
    * **checksum** — two uppercase hex characters. Its algorithm is not published,
      so this checks the *shape* only; only KSeF can confirm the number exists.

  ## What this is for

  Rejecting obviously malformed input before spending a request on it, and catching
  a number pasted from the wrong field. It is not proof an invoice exists.

  See [Numer KSeF](https://github.com/CIRFMF/ksef-api/blob/main/faktury/numer-ksef.md).
  """

  @pattern ~r/\A(\d{10})-(\d{8})-([0-9A-F]{12})-([0-9A-F]{2})\z/

  @typedoc "The parts of a KSeF number."
  @type parts :: %{
          nip: EhKsef.Types.nip(),
          date: Date.t(),
          unique: String.t(),
          checksum: String.t()
        }

  @doc """
  Validates a KSeF number's structure, returning its parts.

  ## Options

    * `:nip` — also require the number to have been issued under this NIP. Useful
      when reconciling: a number whose prefix is not your NIP is someone else's
      invoice, and finding that out locally beats a confusing 404.

  ## Examples

      iex> {:ok, parts} = EhKsef.Invoice.Number.validate("5265877635-20260901-01ABCDEF1234-7A")
      iex> {parts.nip, parts.date}
      {"5265877635", ~D[2026-09-01]}

      iex> {:error, error} = EhKsef.Invoice.Number.validate("not-a-number")
      iex> error.kind
      :validation

  A date that does not exist is rejected:

      iex> {:error, error} = EhKsef.Invoice.Number.validate("5265877635-20260231-01ABCDEF1234-7A")
      iex> error.message =~ "not a real date"
      true

  And the NIP prefix can be cross-checked:

      iex> EhKsef.Invoice.Number.validate("5265877635-20260901-01ABCDEF1234-7A", nip: "1234567890")
      ...> |> elem(0)
      :error
  """
  @spec validate(String.t(), keyword()) :: {:ok, parts()} | {:error, EhKsef.Error.t()}
  def validate(number, opts \\ [])

  def validate(number, opts) when is_binary(number) do
    case Regex.run(@pattern, number) do
      [_all, nip, date, unique, checksum] ->
        with {:ok, parsed} <- parse_date(date, number),
             :ok <- check_nip(nip, Keyword.get(opts, :nip), number) do
          {:ok, %{nip: nip, date: parsed, unique: unique, checksum: checksum}}
        end

      nil ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "#{inspect(number)} is not a KSeF number; expected " <>
             "NNNNNNNNNN-YYYYMMDD-XXXXXXXXXXXX-YY"
         )}
    end
  end

  def validate(number, _opts),
    do:
      {:error,
       EhKsef.Error.new(:validation, "a KSeF number must be a string, got #{inspect(number)}")}

  @doc """
  Whether the number is structurally valid.

  ## Examples

      iex> EhKsef.Invoice.Number.valid?("5265877635-20260901-01ABCDEF1234-7A")
      true

      iex> EhKsef.Invoice.Number.valid?("5265877635-20261301-01ABCDEF1234-7A")
      false

      iex> EhKsef.Invoice.Number.valid?("5265877635-20260901-01abcdef1234-7A")
      false
  """
  @spec valid?(String.t(), keyword()) :: boolean()
  def valid?(number, opts \\ []), do: match?({:ok, _parts}, validate(number, opts))

  @doc """
  Returns the NIP the invoice was issued under, or `nil` if the number is malformed.

  ## Examples

      iex> EhKsef.Invoice.Number.issuer_nip("5265877635-20260901-01ABCDEF1234-7A")
      "5265877635"

      iex> EhKsef.Invoice.Number.issuer_nip("nonsense")
      nil
  """
  @spec issuer_nip(String.t()) :: EhKsef.Types.nip() | nil
  def issuer_nip(number) do
    case validate(number) do
      {:ok, %{nip: nip}} -> nip
      {:error, _reason} -> nil
    end
  end

  @doc """
  Returns the date KSeF accepted the invoice, or `nil` if the number is malformed.

  ## Examples

      iex> EhKsef.Invoice.Number.acceptance_date("5265877635-20260901-01ABCDEF1234-7A")
      ~D[2026-09-01]
  """
  @spec acceptance_date(String.t()) :: Date.t() | nil
  def acceptance_date(number) do
    case validate(number) do
      {:ok, %{date: date}} -> date
      {:error, _reason} -> nil
    end
  end

  @spec parse_date(String.t(), String.t()) :: {:ok, Date.t()} | {:error, EhKsef.Error.t()}
  defp parse_date(<<year::binary-4, month::binary-2, day::binary-2>>, number) do
    with {year, ""} <- Integer.parse(year),
         {month, ""} <- Integer.parse(month),
         {day, ""} <- Integer.parse(day),
         {:ok, date} <- Date.new(year, month, day) do
      {:ok, date}
    else
      _invalid ->
        {:error,
         EhKsef.Error.new(
           :validation,
           "#{inspect(number)} carries #{year}-#{month}-#{day}, which is not a real date"
         )}
    end
  end

  @spec check_nip(String.t(), String.t() | nil, String.t()) :: :ok | {:error, EhKsef.Error.t()}
  defp check_nip(_actual, nil, _number), do: :ok
  defp check_nip(nip, nip, _number), do: :ok

  defp check_nip(actual, expected, number) do
    {:error,
     EhKsef.Error.new(
       :validation,
       "#{inspect(number)} was issued under NIP #{actual}, not #{expected}"
     )}
  end
end
