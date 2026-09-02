defmodule EhKsef.Permissions.State do
  @moduledoc """
  Whether a granted permission is in force.

  Two values, and the distinction matters more than it looks:

    * `:active` — in force now.
    * `:inactive` — granted, but not in force. **This is not revoked.** An indirect
      grant lies dormant until the delegating grant behind it exists, and becomes
      `:active` on its own once it does. Treating `:inactive` as "gone" would show an
      accountant as having lost access they are about to be given.

  A revoked permission is not returned at all.

  See [Uprawnienia](https://github.com/CIRFMF/ksef-api/blob/main/uprawnienia.md).
  """

  @wire_names %{active: "Active", inactive: "Inactive"}

  @atoms Map.new(@wire_names, fn {atom, string} -> {string, atom} end)

  @doc """
  Both states.

  ## Examples

      iex> EhKsef.Permissions.State.states()
      [:active, :inactive]
  """
  @spec states() :: [EhKsef.Types.permission_state()]
  def states, do: Map.keys(@wire_names)

  @doc """
  Translates a state atom into the string KSeF expects.

  ## Examples

      iex> EhKsef.Permissions.State.param(:active)
      "Active"
  """
  @spec param(EhKsef.Types.permission_state()) :: String.t()
  def param(state) do
    case Map.fetch(@wire_names, state) do
      {:ok, wire} -> wire
      :error -> raise ArgumentError, "unknown permission state #{inspect(state)}"
    end
  end

  @doc """
  Decodes a state from a KSeF response.

  An unrecognised value becomes `{:unknown, string}` rather than `nil`, so a state
  added since this release cannot be mistaken for an absent one.

  ## Examples

      iex> EhKsef.Permissions.State.parse("Inactive")
      :inactive

      iex> EhKsef.Permissions.State.parse("Pending")
      {:unknown, "Pending"}

      iex> EhKsef.Permissions.State.parse(nil)
      nil
  """
  @spec parse(String.t() | nil) ::
          EhKsef.Types.permission_state() | {:unknown, String.t()} | nil
  def parse(nil), do: nil
  def parse(wire) when is_binary(wire), do: Map.get(@atoms, wire) || {:unknown, wire}
end
