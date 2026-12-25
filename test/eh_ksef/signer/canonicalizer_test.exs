defmodule EhKsef.Signer.CanonicalizerTest do
  use ExUnit.Case, async: true

  doctest EhKsef.Signer.Canonicalizer

  alias EhKsef.Signer.Canonicalizer

  defp subtree(document, local_name) do
    {:ok, parsed} = Canonicalizer.parse(document)
    [element | _rest] = :xmerl_xpath.string(~c"//*[local-name()='#{local_name}']", parsed)
    element
  end

  describe "exclusive canonicalization" do
    test "drops ancestor declarations a subtree does not use" do
      assert {:ok, ~s(<a:X xmlns:a="A"><a:Y></a:Y></a:X>)} =
               Canonicalizer.canonicalize(~s(<a:X xmlns:a="A" xmlns:b="B"><a:Y/></a:X>))
    end

    test "is idempotent with respect to redundant ancestor declarations" do
      # This property is what lets the signer embed a standalone fragment verbatim
      # and still have a verifier recompute the same digest from the final document.
      declared_high = ~s(<a:X xmlns:a="A" xmlns:b="B"><b:Y>v</b:Y></a:X>)
      declared_low = ~s(<a:X xmlns:a="A"><b:Y xmlns:b="B">v</b:Y></a:X>)

      assert Canonicalizer.canonicalize(declared_high) ==
               Canonicalizer.canonicalize(declared_low)
    end

    test "keeps a default namespace that is actually used" do
      assert {:ok, canonical} =
               Canonicalizer.canonicalize(~s(<Root xmlns="urn:x"><Child>v</Child></Root>))

      assert canonical == ~s(<Root xmlns="urn:x"><Child>v</Child></Root>)
    end
  end

  # `:xmerl_scan` decodes bytes itself. Given code points, it decodes a second time and
  # refuses the document.
  describe "text outside ASCII" do
    test "comes out as the UTF-8 that went in" do
      xml = ~s(<Faktura Opis="Żółw &amp; jaźń"><Nazwa>Spółka ŁĄKA – 5 € 😀</Nazwa></Faktura>)

      assert Canonicalizer.canonicalize(xml) == {:ok, xml}

      assert Canonicalizer.canonicalize(~s(<?xml version="1.0" encoding="UTF-8"?>) <> xml) ==
               {:ok, xml}

      assert Canonicalizer.canonicalize("\uFEFF" <> xml) == {:ok, xml}
    end

    test "is the same text when it is written as character references" do
      assert Canonicalizer.canonicalize("<A>&#x141;&#243;</A>") == {:ok, "<A>Łó</A>"}
    end

    test "is an error when the bytes are not UTF-8" do
      assert {:error, %EhKsef.Error{kind: :signing}} =
               Canonicalizer.parse(<<"<A>", 0xF3, "</A>">>)
    end
  end

  describe "inherited default namespaces" do
    @document ~s(<Root xmlns="urn:outer"><a:Outer xmlns:a="urn:a"><a:Inner>v</a:Inner></a:Outer></Root>)

    test "are dropped from a fully prefixed subtree" do
      # Exclusive C14N: the default namespace is visibly utilized only if some
      # element is unprefixed. xmerl_c14n emits it anyway; we must not.
      assert {:ok, canonical} = Canonicalizer.canonicalize(subtree(@document, "Outer"))

      refute canonical =~ "urn:outer"
      assert canonical == ~s(<a:Outer xmlns:a="urn:a"><a:Inner>v</a:Inner></a:Outer>)
    end

    test "are not merely pushed onto a child element" do
      # A fix that clears only the apex leaves the stray declaration on the first
      # child, because xmerl copies the in-scope namespace onto every element.
      assert {:ok, canonical} = Canonicalizer.canonicalize(subtree(@document, "Outer"))

      refute canonical =~ "xmlns=", "an inherited default namespace leaked into the subtree"
    end

    test "are kept where an unprefixed descendant genuinely uses them" do
      document =
        ~s(<Root xmlns="urn:outer"><a:Outer xmlns:a="urn:a"><Plain>v</Plain></a:Outer></Root>)

      assert {:ok, canonical} = Canonicalizer.canonicalize(subtree(document, "Outer"))
      assert canonical =~ ~s(<Plain xmlns="urn:outer">)
    end
  end

  describe "parse/1" do
    test "returns an error for malformed XML instead of exiting" do
      assert {:error, %EhKsef.Error{kind: :signing}} = Canonicalizer.parse("<Unclosed>")
      assert {:error, %EhKsef.Error{kind: :signing}} = Canonicalizer.parse("not xml at all")
    end
  end
end
