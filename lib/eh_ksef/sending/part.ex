defmodule EhKsef.Sending.Part do
  @moduledoc """
  One part of a batch package: the bytes to upload, and the metadata KSeF verifies.

  A batch package is split *before* encryption and each part encrypted on its own, so
  a part is independently decryptable. That is why two sets of metadata exist here and
  why they must not be confused:

  | Field | Describes |
  | --- | --- |
  | `:size` / `:hash` | the **encrypted** bytes in `:content`, as uploaded |
  | `:plaintext_size` / `:plaintext_hash` | the plaintext this part was made from |

  KSeF checks `:size` and `:hash` against what actually arrives at the presigned URL.
  Produced by `EhKsef.Sending.prepare_package/3`; you should not need to build one.
  """

  @typedoc """
  A single package part.

  `:plaintext_size` and `:plaintext_hash` are `nil` for parts produced by
  `EhKsef.Sending.split_package/3`, which does not encrypt and so has no separate
  plaintext to describe.
  """
  @type t :: %__MODULE__{
          ordinal: pos_integer(),
          content: binary(),
          size: non_neg_integer(),
          hash: String.t(),
          plaintext_size: non_neg_integer() | nil,
          plaintext_hash: String.t() | nil
        }

  @enforce_keys [:ordinal, :content, :size, :hash]
  defstruct [:ordinal, :content, :size, :hash, :plaintext_size, :plaintext_hash]

  @doc """
  The parameters KSeF expects for this part in a batch session's `fileParts`.

  ## Examples

      iex> part = %EhKsef.Sending.Part{ordinal: 1, content: "x", size: 1, hash: "abc="}
      iex> EhKsef.Sending.Part.to_params(part)
      %{"ordinalNumber" => 1, "fileSize" => 1, "fileHash" => "abc="}
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{} = part),
    do: %{"ordinalNumber" => part.ordinal, "fileSize" => part.size, "fileHash" => part.hash}

  defimpl Inspect do
    @moduledoc false
    import Inspect.Algebra

    # Parts run to 100 MB. Printing one would flood a terminal or a crash dump, and
    # the bytes tell a reader nothing the hash does not.
    def inspect(%EhKsef.Sending.Part{} = part, opts) do
      concat([
        "#EhKsef.Sending.Part<",
        to_doc(
          [
            ordinal: part.ordinal,
            content: "#{byte_size(part.content)} bytes",
            size: part.size,
            hash: part.hash
          ],
          opts
        ),
        ">"
      ])
    end
  end
end
