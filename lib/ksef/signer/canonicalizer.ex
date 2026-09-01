defmodule KSeF.Signer.Canonicalizer do
  @moduledoc """
  Exclusive XML canonicalization, correcting one deviation in `xmerl_c14n`.

  [Exclusive C14N](https://www.w3.org/TR/xml-exc-c14n/) says a namespace declaration
  is emitted only where its prefix is *visibly utilized* — that is, used by the
  element's own name or by one of its attributes. Declarations merely inherited from
  ancestors outside the subtree are dropped. For the **default** namespace, "visibly
  utilized" means some element in the subtree has no prefix at all.

  `xmerl_c14n` gets this right for prefixed namespaces but not for the default one:
  canonicalizing a subtree extracted from a parsed document emits the enclosing
  document's `xmlns="…"` on the apex even when every element in the subtree is
  prefixed and nothing uses it.

  That matters here because `xades:SignedProperties` is fully prefixed but sits
  inside an `AuthTokenRequest` that declares a default namespace. A spec-compliant
  verifier — KSeF's — canonicalizes it *without* the inherited `xmlns`. Left
  uncorrected, this library would compute a different digest than the verifier and
  every signature would be rejected.

  `canonicalize/1` therefore clears the inherited default namespace before delegating
  to `xmerl_c14n`, when and only when no element in the subtree is unprefixed.
  """

  # Field positions in xmerl's records, from `xmerl/include/xmerl.hrl`:
  #   xmlElement:   {name, expanded_name, nsinfo, namespace, parents, pos,
  #                  attributes, content, ...}
  #   xmlNamespace: {default, nodes}
  @nsinfo 3
  @namespace 4
  @content 8

  @doc """
  Canonicalizes an XML fragment with Exclusive C14N, without comments.

  Accepts an `:xmlElement` record or anything `XmerlC14n` can parse.

  ## Examples

      iex> {:ok, canonical} = KSeF.Signer.Canonicalizer.canonicalize(~s(<a:X xmlns:a="A" xmlns:b="B"><a:Y/></a:X>))
      iex> canonical
      ~s(<a:X xmlns:a="A"><a:Y></a:Y></a:X>)

  An inherited default namespace nothing uses is dropped, as the specification requires:

      iex> document = ~s(<Root xmlns="urn:outer"><a:Inner xmlns:a="urn:a">v</a:Inner></Root>)
      iex> {element, _rest} = document |> String.to_charlist() |> :xmerl_scan.string(namespace_conformant: true, quiet: true)
      iex> [inner | _] = :xmerl_xpath.string(~c"//*[local-name()='Inner']", element)
      iex> {:ok, canonical} = KSeF.Signer.Canonicalizer.canonicalize(inner)
      iex> canonical
      ~s(<a:Inner xmlns:a="urn:a">v</a:Inner>)
  """
  @spec canonicalize(tuple() | iodata()) :: {:ok, binary()} | {:error, KSeF.Error.t()}
  def canonicalize(element) when is_tuple(element) do
    canonical =
      element
      |> drop_unused_default_namespace()
      |> XmerlC14n.canonicalize!(false)
      |> IO.iodata_to_binary()

    {:ok, canonical}
  rescue
    error ->
      {:error, KSeF.Error.new(:signing, "canonicalization failed: #{message(error)}")}
  end

  def canonicalize(xml) do
    with {:ok, parsed} <- parse(xml), do: canonicalize(parsed)
  end

  @doc """
  Parses XML into an `:xmlElement` record, reporting malformed input as an error
  rather than raising or exiting.

  `:xmerl_scan` signals parse failures by exiting, which is awkward to handle at a
  call site, so this normalizes both that and any raised exception into
  `{:error, %KSeF.Error{kind: :signing}}`.

  ## Examples

      iex> {:ok, element} = KSeF.Signer.Canonicalizer.parse("<Doc/>")
      iex> elem(element, 1)
      :Doc

      iex> {:error, error} = KSeF.Signer.Canonicalizer.parse("<Unclosed>")
      iex> error.kind
      :signing
  """
  @spec parse(iodata()) :: {:ok, tuple()} | {:error, KSeF.Error.t()}
  def parse(xml) do
    charlist = xml |> IO.iodata_to_binary() |> String.to_charlist()
    {parsed, _rest} = :xmerl_scan.string(charlist, namespace_conformant: true, quiet: true)
    {:ok, parsed}
  rescue
    error ->
      {:error, KSeF.Error.new(:signing, "the document is not well-formed XML: #{message(error)}")}
  catch
    :exit, _reason ->
      {:error, KSeF.Error.new(:signing, "the document is not well-formed XML")}
  end

  # --- Private --------------------------------------------------------------

  # An element visibly utilizes the default namespace only when it has no prefix.
  # Clearing it on every prefixed element leaves it declared on the topmost
  # unprefixed element, if there is one, and nowhere at all if there is not —
  # which is what Exclusive C14N prescribes. The walk has to be recursive: xmerl
  # copies the in-scope namespace record onto every element, so clearing only the
  # apex just pushes the stray declaration onto its first child.
  @spec drop_unused_default_namespace(term()) :: term()
  defp drop_unused_default_namespace(element)
       when is_tuple(element) and elem(element, 0) == :xmlElement do
    element = update_in_content(element)

    if prefixed?(element) do
      namespace = element |> elem(@namespace) |> put_elem(1, [])
      put_elem(element, @namespace, namespace)
    else
      element
    end
  end

  defp drop_unused_default_namespace(node), do: node

  @spec update_in_content(tuple()) :: tuple()
  defp update_in_content(element) do
    content = element |> elem(@content) |> Enum.map(&drop_unused_default_namespace/1)
    put_elem(element, @content, content)
  end

  # xmerl records a prefix in `nsinfo` as `{prefix, local_name}`, and leaves it
  # `[]` for an unprefixed element.
  @spec prefixed?(tuple()) :: boolean()
  defp prefixed?(element), do: elem(element, @nsinfo) != []

  @spec message(Exception.t() | term()) :: String.t()
  defp message(%{__exception__: true} = error), do: Exception.message(error)
  defp message(other), do: inspect(other)
end
