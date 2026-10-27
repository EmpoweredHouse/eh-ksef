defmodule EhKsef.Server.JSON do
  @moduledoc false

  # Renders a response payload with the service's own field naming: structs are
  # flattened, keys become strings, and the trailing `?` of a predicate field is
  # dropped. Routes write snake_case atoms; this is what stops a struct dumped
  # with `Map.from_struct/1` from smuggling `can_request?` past them.
  #
  # `test/eh_ksef/server/server_test.exs` asserts the rule over every response.

  alias EhKsef.Crypto.Encryption

  @doc false
  @spec normalize(term()) :: term()
  def normalize(%DateTime{} = value), do: value
  def normalize(%Date{} = value), do: value
  def normalize(%Decimal{} = value), do: value

  # The key is raw bytes, and raw bytes are not JSON. Base64 here rather than
  # letting `Jason` raise on the one field a caller cannot afford to lose.
  def normalize(%Encryption{} = encryption) do
    %{
      "key" => base64(encryption.key),
      "iv" => base64(encryption.iv),
      "public_key_id" => encryption.public_key_id
    }
  end

  def normalize(%_struct{} = struct), do: struct |> Map.from_struct() |> normalize()

  # A value this release does not know, as KSeF wrote it: a tuple is not JSON, and the
  # word is what a caller of the service can act on.
  def normalize({:unknown, wire}) when is_binary(wire), do: wire

  def normalize(%{} = map),
    do: Map.new(map, fn {key, value} -> {key(key), normalize(value)} end)

  def normalize(list) when is_list(list), do: Enum.map(list, &normalize/1)
  def normalize(value), do: value

  @spec key(term()) :: term()
  defp key(key) when is_atom(key) and not is_boolean(key) and not is_nil(key),
    do: key |> Atom.to_string() |> key()

  defp key(key) when is_binary(key), do: String.replace_suffix(key, "?", "")
  defp key(key), do: key

  @spec base64(binary() | nil) :: String.t() | nil
  defp base64(nil), do: nil
  defp base64(bytes) when is_binary(bytes), do: Base.encode64(bytes)
end
