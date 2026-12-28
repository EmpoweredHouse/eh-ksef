defmodule EhKsef.XML do
  @moduledoc false

  # The one place that hands a document to `:xmerl_scan`. (A schema is the caller's own
  # file, and `:xmerl_xsd` reads it.) Every document this library reads comes from
  # outside it, and none of KSeF's carries a document type declaration (DTD), so a
  # document with one is refused, whatever the declaration says.
  #
  # `:xmerl_scan` has no option for that, and what it does with an external DTD differs
  # between patches of OTP 28: some read it, some skip it without a word. It does call
  # out for each part of a declaration, and `refuse/0` answers each call:
  #
  #   * `:rules` — a declaration inside the brackets is about to be stored;
  #   * `:fetch_fun` — a DTD is about to be read;
  #   * `:doctype_DTD` — the DTD to read where the scanner would read none. It is what
  #     brings a bare `<!DOCTYPE a>`, and an external DTD that would be skipped, to
  #     `:fetch_fun`. A document without a declaration never gets there, because
  #     `:validation` is off;
  #   * `allow_entities: false` — OTP's default, named here because the refusal depends
  #     on it: the scanner exits on an entity's declaration before it stores it.

  # The scanner stops at the end of the root element and hands back what follows it. That
  # is refused too: a caller would otherwise take the whole text as read, or as signed.

  @refusal "it has a document type declaration (DTD), which this library does not accept"

  # Returns the root element. Raises on a declaration and on content after the root, and
  # exits on malformed XML, as `:xmerl_scan` does: each caller turns both into its own
  # kind of error.
  #
  # Takes the text as it came and hands its bytes over, because the scanner decodes them
  # itself. A charlist of code points (`String.to_charlist/1`) is decoded a second time,
  # which fails on the first letter outside ASCII.
  @spec scan!(binary()) :: tuple()
  def scan!(document) when is_binary(document) do
    # The scanner makes a table of its own when it is given none, and with `:rules`
    # functions set it never deletes it.
    table = :ets.new(__MODULE__, [:private])

    try do
      {element, rest} =
        :xmerl_scan.string(:erlang.binary_to_list(document), [
          {:namespace_conformant, true},
          {:quiet, true},
          {:allow_entities, false},
          {:rules, &no_rule/3, &refuse_rule/4, nil},
          {:rules, table},
          {:fetch_fun, &refuse_fetch/2},
          {:doctype_DTD, ~c"refused"}
        ])

      # The scanner has already read past white space, comments and processing instructions.
      if rest != [], do: raise(ArgumentError, "it has content after its root element")

      element
    catch
      :exit, {:fatal, {{:error, :entities_not_allowed}, _file, _line, _column}} -> refuse()
    after
      :ets.delete(table)
    end
  end

  @spec no_rule(atom(), term(), term()) :: :undefined
  defp no_rule(_context, _name, _state), do: :undefined

  @spec refuse_rule(atom(), term(), term(), term()) :: no_return()
  defp refuse_rule(_context, _name, _value, _state), do: refuse()

  @spec refuse_fetch(term(), term()) :: no_return()
  defp refuse_fetch(_spec, _state), do: refuse()

  @spec refuse() :: no_return()
  defp refuse, do: raise(ArgumentError, @refusal)
end
