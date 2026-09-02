defmodule EhKsef.Sending.Package do
  @moduledoc """
  A batch package ready to be declared and uploaded: the archive, its parts, and the
  key they were encrypted with.

  ## Why the key lives here

  A batch session declares one encryption key, while the parts are encrypted before
  the session exists. Those are two places the same key has to appear, and when they
  were separate arguments nothing stopped them differing: KSeF would accept the
  upload — the part hashes describe the ciphertext and still match — and then fail to
  decrypt, minutes later, with an error that pointed nowhere near the cause.

  Carrying the key on the package removes the possibility. `prepare_package/3`
  produces it, `EhKsef.Sending.open_batch/4` reads the key, the archive metadata and
  the parts from this one value, and there is no second key to get wrong.

  Keep it until the upload finishes. Nothing here is needed afterwards — unlike an
  invoice *export*, where the key is the only way to read the result.

  See [Sesja wsadowa](https://github.com/CIRFMF/ksef-api/blob/main/sesja-wsadowa.md).
  """

  alias EhKsef.Crypto.Encryption
  alias EhKsef.Sending.Part

  @typedoc """
  A prepared batch package.

    * `:encryption` — the key every part in `:parts` is encrypted with, and the one
      the session must declare.
    * `:size` / `:hash` — describe the **plaintext** archive, which is what
      `batchFile` declares. Each part's own metadata describes its ciphertext.
  """
  @type t :: %__MODULE__{
          encryption: Encryption.t(),
          size: non_neg_integer(),
          hash: String.t(),
          compression: EhKsef.Types.compression(),
          parts: [Part.t()]
        }

  @enforce_keys [:encryption, :size, :hash]
  defstruct [:encryption, :size, :hash, compression: :zip, parts: []]

  @doc """
  The `batchFile` parameters KSeF expects when declaring this package.

  ## Examples

      iex> {:ok, encryption} = EhKsef.Crypto.generate_encryption(EhKsef.Config.new(environment: :test))
      iex> package = %EhKsef.Sending.Package{encryption: encryption, size: 5, hash: "abc="}
      iex> EhKsef.Sending.Package.to_params(package)
      %{"fileSize" => 5, "fileHash" => "abc=", "compressionType" => "Zip", "fileParts" => []}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{} = package) do
    %{
      "fileSize" => package.size,
      "fileHash" => package.hash,
      "compressionType" => compression(package.compression),
      "fileParts" => Enum.map(package.parts, &Part.to_params/1)
    }
  end

  @spec compression(EhKsef.Types.compression()) :: String.t()
  defp compression(:zip), do: "Zip"
  defp compression(:tar_gz), do: "TarGz"
end
