defmodule EhKsef.Crypto.Encryption do
  @moduledoc """
  A symmetric key and IV for one KSeF operation, together with the key sealed for
  the Ministry of Finance.

  KSeF never sees your symmetric key in the clear. The scheme is standard hybrid
  encryption: a fresh AES-256 key encrypts the payload, and that key is itself
  wrapped with the Ministry's RSA public key, so only KSeF can unwrap it.

  | Element | Algorithm |
  | --- | --- |
  | Payload | AES-256-CBC with PKCS#7 padding |
  | Key wrapping | RSAES-OAEP, MGF1-SHA-256, digest SHA-256 |
  | Key | 256 bits | 
  | IV | 128 bits |

  Generate one with `EhKsef.Crypto.generate_encryption/2`. The Ministry recommends a
  **fresh key per session or export** — reusing one across sessions gains nothing
  and widens the blast radius if it leaks.

  `key` and `iv` are the raw secrets and must stay local; only `encrypted_key`,
  `iv` and `public_key_id` are sent to KSeF, in the `encryption` object of
  `POST /sessions/online`, `POST /sessions/batch` and `POST /invoices/exports`.

  See [Klucze publiczne do szyfrowania](https://github.com/CIRFMF/ksef-api/blob/main/bezpieczenstwo/klucze-publiczne-do-szyfrowania.md).
  """

  @typedoc """
  Symmetric material for one operation.

    * `:key` — raw 32-byte AES key. **Secret.** Never send or log this.
    * `:iv` — raw 16-byte initialization vector. Sent to KSeF Base64-encoded.
    * `:encrypted_key` — `:key` sealed with the Ministry's RSA public key.
    * `:public_key_id` — which Ministry key sealed it, so the server can pick the
      matching private key across a key rotation.
  """
  @type t :: %__MODULE__{
          key: binary(),
          iv: binary(),
          encrypted_key: binary(),
          public_key_id: EhKsef.Types.public_key_id() | nil
        }

  @enforce_keys [:key, :iv, :encrypted_key]
  defstruct [:key, :iv, :encrypted_key, :public_key_id]

  @doc """
  Renders the parts KSeF expects in an `encryption` request object.

  Base64-encodes the wrapped key and the IV, and includes `publicKeyId` when known.
  The raw `:key` is never included.

  ## Examples

      iex> encryption = %EhKsef.Crypto.Encryption{
      ...>   key: <<0::256>>, iv: <<1::128>>, encrypted_key: "sealed", public_key_id: "kid"
      ...> }
      iex> EhKsef.Crypto.Encryption.to_params(encryption)
      %{
        "encryptedSymmetricKey" => "c2VhbGVk",
        "initializationVector" => "AAAAAAAAAAAAAAAAAAAAAQ==",
        "publicKeyId" => "kid"
      }
  """
  @spec to_params(t()) :: map()
  def to_params(%__MODULE__{} = encryption) do
    %{
      "encryptedSymmetricKey" => Base.encode64(encryption.encrypted_key),
      "initializationVector" => Base.encode64(encryption.iv)
    }
    |> maybe_put("publicKeyId", encryption.public_key_id)
  end

  @spec maybe_put(map(), String.t(), term()) :: map()
  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, value), do: Map.put(map, key, value)

  defimpl Inspect do
    @moduledoc false
    import Inspect.Algebra

    # The AES key is a live secret; keep it out of logs, crash dumps and IEx history.
    def inspect(%EhKsef.Crypto.Encryption{} = encryption, opts) do
      concat([
        "#EhKsef.Crypto.Encryption<",
        to_doc(
          [
            key: "**redacted**",
            iv: Base.encode64(encryption.iv),
            public_key_id: encryption.public_key_id
          ],
          opts
        ),
        ">"
      ])
    end
  end
end
