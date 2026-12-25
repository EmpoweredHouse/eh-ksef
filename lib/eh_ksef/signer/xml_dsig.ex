defmodule EhKsef.Signer.XmlDSig do
  @moduledoc """
  The default `EhKsef.Signer`: an enveloped **XAdES-BES** signer in pure Elixir.

  No external binary is involved — no `xmlsec1`, no `openssl` CLI. Canonicalization
  comes from [`xmerl_c14n`](https://hex.pm/packages/xmerl_c14n) and the signature
  from OTP's `:public_key`.

  ## What it produces

  An enveloped signature appended to the document root, containing two references,
  which is what XAdES requires:

    * `URI=""` — the whole document, with the *enveloped-signature* transform
      (remove `ds:Signature`) followed by exclusive canonicalization.
    * `URI="#<id>"` with `Type="http://uri.etsi.org/01903#SignedProperties"` — the
      `xades:SignedProperties` element, carrying `SigningTime` and
      `SigningCertificate` (the certificate's digest, issuer DN and serial).

  A signature over the document alone would be XML-DSig, not XAdES; the second
  reference is what binds the signing certificate and time into the signed data.

  ## Supported keys

  | Key | `:signature_algorithm` | Signature encoding |
  | --- | --- | --- |
  | RSA (≥ 2048 bits) | `:rsa_pkcs1` (default) | raw, as `:public_key` returns |
  | RSA (≥ 2048 bits) | `:rsa_pss` | raw, MGF1 with the same digest |
  | EC (P-256/384/521) | `:ecdsa` | fixed-width `r \\|\\| s` |

  ECDSA needs care: `:public_key.sign/3` returns a DER `SEQUENCE(r, s)`, but XMLDSig
  requires `r || s`, each zero-padded to the curve's field width. The width is
  derived from the curve rather than assumed, so P-384 and P-521 work as well as
  P-256. (P-521 pads to 66 bytes, not 65 — its field is 521 bits.)

  ## Why the canonical forms are built the way they are

  Exclusive canonicalization emits a namespace declaration on the outermost element
  that *visibly utilizes* its prefix, and ignores declarations inherited from
  ancestors outside the subtree. That makes it idempotent with respect to redundant
  ancestor declarations: canonicalizing `<a:X xmlns:a="A" xmlns:b="B"><b:Y/></a:X>`
  and `<a:X xmlns:a="A"><b:Y xmlns:b="B"/></a:X>` yields identical bytes.

  This module relies on that property. Each signed fragment is built as a standalone
  document with its namespaces declared on its own root, canonicalized to get the
  bytes to digest, and then embedded verbatim in the final document. A verifier that
  re-canonicalizes the fragment from its position inside `ds:Signature` computes the
  same bytes, so the signature verifies. The alternative — string-surgery to strip
  namespace declarations before embedding — is what makes hand-rolled XAdES signers
  fragile.

  ## Reference

    * [Podpis XAdES](https://github.com/CIRFMF/ksef-api/blob/main/auth/podpis-xades.md)
    * [XML Signature Syntax and Processing](https://www.w3.org/TR/xmldsig-core/)
    * [ETSI EN 319 132-1 (XAdES)](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/)
  """

  @behaviour EhKsef.Signer

  alias EhKsef.Signer.Canonicalizer
  alias EhKsef.X509.DN

  @ds_ns "http://www.w3.org/2000/09/xmldsig#"
  @xades_ns "http://uri.etsi.org/01903/v1.3.2#"
  @signed_properties_type "http://uri.etsi.org/01903#SignedProperties"
  @enveloped_transform "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
  @exc_c14n "http://www.w3.org/2001/10/xml-exc-c14n#"

  @digest_uris %{
    sha: "http://www.w3.org/2000/09/xmldsig#sha1",
    sha256: "http://www.w3.org/2001/04/xmlenc#sha256",
    sha384: "http://www.w3.org/2001/04/xmldsig-more#sha384",
    sha512: "http://www.w3.org/2001/04/xmlenc#sha512"
  }

  @signature_uris %{
    {:rsa_pkcs1, :sha} => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    {:rsa_pkcs1, :sha256} => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    {:rsa_pkcs1, :sha384} => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    {:rsa_pkcs1, :sha512} => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    {:rsa_pss, :sha} => "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
    {:rsa_pss, :sha256} => "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
    {:rsa_pss, :sha384} => "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
    {:rsa_pss, :sha512} => "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
    {:ecdsa, :sha} => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
    {:ecdsa, :sha256} => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    {:ecdsa, :sha384} => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    {:ecdsa, :sha512} => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
  }

  # Byte width of one ECDSA signature component, per curve. P-521's field is 521
  # bits, so its components are 66 bytes — not 65.
  @doc """
  Signs an XML document with an enveloped XAdES-BES signature.

  A document with a document type declaration (`<!DOCTYPE …>`) is refused.

  ## Options

    * `:key` (required) — an RSA or EC private key, as returned by
      `X509.PrivateKey.from_pem/1` or built by `X509.PrivateKey.new_ec/1`.
    * `:certificate` (required) — the matching certificate. Accepts an
      `X509.Certificate` struct, DER, or PEM.
    * `:digest` — `:sha256` (default), `:sha384`, `:sha512` or `:sha`.
    * `:signature_algorithm` — `:rsa_pkcs1` (default for RSA keys), `:rsa_pss`, or
      `:ecdsa` (default and only option for EC keys).
    * `:signing_time` — `DateTime` for `xades:SigningTime`; defaults to now, UTC.
    * `:signature_id` — value of the `Id` attribute on `ds:Signature`, default
      `"Signature"`.

  ## Examples

      iex> key = X509.PrivateKey.new_ec(:secp256r1)
      iex> certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Jan Kowalski")
      iex> document = ~s(<AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0"/>)
      iex> {:ok, signed} = EhKsef.Signer.XmlDSig.sign(document, key: key, certificate: certificate)
      iex> signed =~ "<ds:Signature"
      true
      iex> EhKsef.Signer.XmlDSig.verify(signed, certificate)
      :ok
  """
  @impl true
  @spec sign(iodata(), EhKsef.Signer.opts()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  def sign(document, opts) do
    with {:ok, params} <- build_params(opts),
         :ok <- ensure_ascii_based(document),
         :ok <- ensure_text(params.signature_id, "the signature id"),
         :ok <- ensure_text(issuer(params.certificate), "the issuer of the certificate"),
         do: do_sign(document, params)
  end

  # `assemble/6` finds the root's closing tag by its bytes, and those are the ASCII ones in
  # every encoding `:xmerl_scan` reads but UTF-16, which alone has a zero byte in its markup.
  @spec ensure_ascii_based(iodata()) :: :ok | {:error, EhKsef.Error.t()}
  defp ensure_ascii_based(document) do
    if document |> IO.iodata_to_binary() |> String.contains?(<<0>>) do
      {:error, EhKsef.Error.new(:signing, "a document in UTF-16 cannot be signed; use UTF-8")}
    else
      :ok
    end
  end

  @spec ensure_text(String.t(), String.t()) :: :ok | {:error, EhKsef.Error.t()}
  defp ensure_text(text, what) do
    if String.valid?(text) do
      :ok
    else
      {:error, EhKsef.Error.new(:signing, "#{what} is not in UTF-8, so it cannot be written")}
    end
  end

  @spec issuer(term()) :: String.t()
  defp issuer(certificate), do: certificate |> X509.Certificate.issuer() |> DN.to_rfc4514()

  @spec do_sign(iodata(), map()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp do_sign(document, params) do
    properties_xml =
      signed_properties(
        params.properties_id,
        params.signing_time,
        params.certificate,
        params.digest
      )

    with {:ok, document_digest} <- canonical_digest(document, params.digest),
         {:ok, properties_digest} <- canonical_digest(properties_xml, params.digest),
         signed_info_xml =
           signed_info(
             params.signature_uri,
             params.digest,
             document_digest,
             params.properties_id,
             properties_digest
           ),
         {:ok, canonical} <- canonicalize(signed_info_xml),
         {:ok, signature} <-
           sign_bytes(canonical, params.key, params.digest, params.algorithm) do
      assemble(
        document,
        params.signature_id,
        signed_info_xml,
        signature,
        params.certificate,
        properties_xml
      )
    end
  end

  # Resolving every option up front keeps the signing path a flat pipeline
  # instead of a nest of `with` blocks.
  @spec build_params(keyword()) :: {:ok, map()} | {:error, EhKsef.Error.t()}
  defp build_params(opts) do
    with {:ok, key} <- fetch_key(opts),
         {:ok, certificate} <- fetch_certificate(opts),
         {:ok, digest} <- fetch_digest(opts),
         {:ok, algorithm} <- fetch_algorithm(opts, key),
         {:ok, signature_uri} <- signature_uri(algorithm, digest) do
      signature_id = Keyword.get(opts, :signature_id, "Signature")

      {:ok,
       %{
         key: key,
         certificate: certificate,
         digest: digest,
         algorithm: algorithm,
         signature_uri: signature_uri,
         signature_id: signature_id,
         properties_id: signature_id <> "-SignedProperties",
         signing_time: Keyword.get(opts, :signing_time, DateTime.utc_now())
       }}
    end
  end

  @doc """
  Verifies an enveloped XAdES signature against a certificate.

  Recomputes both reference digests and checks the signature over `ds:SignedInfo`.
  Intended for tests and for verifying documents you produced — KSeF verifies
  incoming signatures itself, and this performs no certificate chain or revocation
  checking, so it is not a trust decision.

  Returns `:ok`, or `{:error, %EhKsef.Error{kind: :signing}}` naming what failed.

  ## Examples

      iex> key = X509.PrivateKey.new_rsa(2048)
      iex> certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Acme")
      iex> {:ok, signed} = EhKsef.Signer.XmlDSig.sign("<Doc/>", key: key, certificate: certificate)
      iex> EhKsef.Signer.XmlDSig.verify(signed, certificate)
      :ok

      iex> key = X509.PrivateKey.new_rsa(2048)
      iex> certificate = X509.Certificate.self_signed(key, "/C=PL/CN=Acme")
      iex> {:ok, signed} = EhKsef.Signer.XmlDSig.sign("<Doc/>", key: key, certificate: certificate)
      iex> {:error, error} = EhKsef.Signer.XmlDSig.verify(String.replace(signed, "<Doc>", "<Doc x=\\"1\\">"), certificate)
      iex> error.kind
      :signing
  """
  @spec verify(iodata(), term()) :: :ok | {:error, EhKsef.Error.t()}
  def verify(signed_document, certificate) do
    with {:ok, certificate} <- normalize_certificate(certificate),
         {:ok, parsed} <- parse(signed_document),
         {:ok, signed_info} <- extract(parsed, ~c"SignedInfo"),
         {:ok, canonical_signed_info} <- canonicalize(signed_info),
         {:ok, algorithm, digest} <- parsed_algorithm(signed_info),
         {:ok, signature} <- signature_value(parsed, algorithm, certificate),
         :ok <- verify_document_digest(parsed, signed_info, digest),
         :ok <- verify_properties_digest(parsed, signed_info, digest) do
      public_key = X509.Certificate.public_key(certificate)

      if EhKsef.Crypto.Signature.verify(
           canonical_signed_info,
           signature,
           public_key,
           digest,
           algorithm
         ) do
        :ok
      else
        {:error, EhKsef.Error.new(:signing, "the signature over ds:SignedInfo does not verify")}
      end
    end
  end

  # --- Building -------------------------------------------------------------

  @spec signed_properties(String.t(), DateTime.t(), term(), atom()) :: binary()
  defp signed_properties(properties_id, signing_time, certificate, digest) do
    der = X509.Certificate.to_der(certificate)
    certificate_digest = digest |> :crypto.hash(der) |> Base.encode64()
    issuer = issuer(certificate)
    serial = X509.Certificate.serial(certificate)
    timestamp = signing_time |> DateTime.truncate(:second) |> DateTime.to_iso8601()

    # Both namespaces are declared here so this fragment stands alone. Exclusive
    # C14N drops the unused xmlns:ds from this element and re-emits it on the
    # ds:* descendants, matching what a verifier computes from the final document.
    """
    <xades:SignedProperties xmlns:xades="#{@xades_ns}" xmlns:ds="#{@ds_ns}" Id="#{escape_attr(properties_id)}">\
    <xades:SignedSignatureProperties>\
    <xades:SigningTime>#{timestamp}</xades:SigningTime>\
    <xades:SigningCertificate>\
    <xades:Cert>\
    <xades:CertDigest>\
    <ds:DigestMethod Algorithm="#{digest_uri(digest)}"></ds:DigestMethod>\
    <ds:DigestValue>#{certificate_digest}</ds:DigestValue>\
    </xades:CertDigest>\
    <xades:IssuerSerial>\
    <ds:X509IssuerName>#{escape(issuer)}</ds:X509IssuerName>\
    <ds:X509SerialNumber>#{serial}</ds:X509SerialNumber>\
    </xades:IssuerSerial>\
    </xades:Cert>\
    </xades:SigningCertificate>\
    </xades:SignedSignatureProperties>\
    </xades:SignedProperties>\
    """
    |> String.trim_trailing("\n")
  end

  @spec signed_info(String.t(), atom(), String.t(), String.t(), String.t()) :: binary()
  defp signed_info(signature_uri, digest, document_digest, properties_id, properties_digest) do
    """
    <ds:SignedInfo xmlns:ds="#{@ds_ns}">\
    <ds:CanonicalizationMethod Algorithm="#{@exc_c14n}"></ds:CanonicalizationMethod>\
    <ds:SignatureMethod Algorithm="#{signature_uri}"></ds:SignatureMethod>\
    <ds:Reference URI="">\
    <ds:Transforms>\
    <ds:Transform Algorithm="#{@enveloped_transform}"></ds:Transform>\
    <ds:Transform Algorithm="#{@exc_c14n}"></ds:Transform>\
    </ds:Transforms>\
    <ds:DigestMethod Algorithm="#{digest_uri(digest)}"></ds:DigestMethod>\
    <ds:DigestValue>#{document_digest}</ds:DigestValue>\
    </ds:Reference>\
    <ds:Reference Type="#{@signed_properties_type}" URI="##{escape_attr(properties_id)}">\
    <ds:Transforms>\
    <ds:Transform Algorithm="#{@exc_c14n}"></ds:Transform>\
    </ds:Transforms>\
    <ds:DigestMethod Algorithm="#{digest_uri(digest)}"></ds:DigestMethod>\
    <ds:DigestValue>#{properties_digest}</ds:DigestValue>\
    </ds:Reference>\
    </ds:SignedInfo>\
    """
    |> String.trim_trailing("\n")
  end

  # Splices the signature in before the root element's closing tag. Working on the
  # original bytes rather than a re-serialized parse tree keeps the document the
  # caller passed in byte-identical, which matters because it is what was digested.
  @spec assemble(iodata(), String.t(), binary(), binary(), term(), binary()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp assemble(document, signature_id, signed_info_xml, signature, certificate, properties_xml) do
    certificate_b64 = certificate |> X509.Certificate.to_der() |> Base.encode64()

    signature_xml =
      """
      <ds:Signature xmlns:ds="#{@ds_ns}" xmlns:xades="#{@xades_ns}" Id="#{escape_attr(signature_id)}">\
      #{signed_info_xml}\
      <ds:SignatureValue>#{Base.encode64(signature)}</ds:SignatureValue>\
      <ds:KeyInfo>\
      <ds:X509Data>\
      <ds:X509Certificate>#{certificate_b64}</ds:X509Certificate>\
      </ds:X509Data>\
      </ds:KeyInfo>\
      <ds:Object>\
      <xades:QualifyingProperties Target="##{escape_attr(signature_id)}">\
      #{properties_xml}\
      </xades:QualifyingProperties>\
      </ds:Object>\
      </ds:Signature>\
      """
      |> String.trim_trailing("\n")

    document
    |> IO.iodata_to_binary()
    |> insert_before_root_close(signature_xml)
  end

  # The root element's name comes from the parsed document, not from scanning the
  # bytes for the first tag-like string. A comment before the root can
  # contain something that looks like a tag — `<!-- <Fake> -->` — and a byte scan
  # picks that up and then fails looking for its closing tag.
  @spec insert_before_root_close(binary(), binary()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp insert_before_root_close(document, signature_xml) do
    with {:ok, root} <- root_name(document) do
      case :binary.matches(document, "</#{root}>") do
        [] -> expand_self_closing(document, signature_xml, root)
        matches -> splice_before(document, signature_xml, matches)
      end
    end
  end

  @spec root_name(binary()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp root_name(document) do
    with {:ok, parsed} <- parse(document), do: {:ok, parsed |> elem(1) |> to_string()}
  end

  # `<Root/>` cannot hold a signature, so rewrite it as `<Root>…</Root>`.
  @spec expand_self_closing(binary(), binary(), binary()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp expand_self_closing(document, signature_xml, root) do
    pattern = ~r/<\s*#{Regex.escape(root)}(?:\s[^>]*?)?\/>/

    case Regex.run(pattern, document, return: :index) do
      [{start, length} | _rest] ->
        opening = document |> binary_part(start, length) |> String.replace_suffix("/>", ">")
        tail = start + length

        {:ok,
         binary_part(document, 0, start) <>
           opening <>
           signature_xml <>
           "</#{root}>" <>
           binary_part(document, tail, byte_size(document) - tail)}

      nil ->
        {:error, EhKsef.Error.new(:signing, "could not locate the <#{root}> element")}
    end
  end

  # The *last* occurrence, so a nested element of the same name cannot capture it.
  @spec splice_before(binary(), binary(), [{non_neg_integer(), non_neg_integer()}]) ::
          {:ok, binary()}
  defp splice_before(document, signature_xml, matches) do
    {offset, _length} = List.last(matches)

    {:ok,
     binary_part(document, 0, offset) <>
       signature_xml <>
       binary_part(document, offset, byte_size(document) - offset)}
  end

  # --- Canonicalization and digests ----------------------------------------

  @spec canonical_digest(iodata(), atom()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp canonical_digest(xml, digest) do
    with {:ok, canonical} <- canonicalize(xml), do: {:ok, digest_b64(canonical, digest)}
  end

  @spec canonicalize(iodata() | tuple()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp canonicalize(xml), do: Canonicalizer.canonicalize(xml)

  @spec parse(iodata()) :: {:ok, tuple()} | {:error, EhKsef.Error.t()}
  defp parse(xml), do: Canonicalizer.parse(xml)

  # --- Signing --------------------------------------------------------------

  # Shared with KOD II QR link signing; see EhKsef.Crypto.Signature for why ECDSA
  # needs the IEEE P1363 encoding rather than the DER OTP produces.
  @spec sign_bytes(binary(), term(), atom(), atom()) ::
          {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp sign_bytes(data, key, digest, algorithm),
    do: EhKsef.Crypto.Signature.sign(data, key, digest, algorithm)

  # --- Option handling ------------------------------------------------------

  @spec fetch_key(keyword()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp fetch_key(opts) do
    case Keyword.fetch(opts, :key) do
      {:ok, key} -> {:ok, key}
      :error -> {:error, EhKsef.Error.new(:signing, "a :key is required to sign")}
    end
  end

  @spec fetch_certificate(keyword()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp fetch_certificate(opts) do
    case Keyword.fetch(opts, :certificate) do
      {:ok, certificate} -> normalize_certificate(certificate)
      :error -> {:error, EhKsef.Error.new(:signing, "a :certificate is required to sign")}
    end
  end

  @spec normalize_certificate(term()) :: {:ok, term()} | {:error, EhKsef.Error.t()}
  defp normalize_certificate({:OTPCertificate, _tbs, _algorithm, _signature} = certificate),
    do: {:ok, certificate}

  defp normalize_certificate(certificate) when is_binary(certificate) do
    if String.contains?(certificate, "-----BEGIN") do
      case X509.Certificate.from_pem(certificate) do
        {:ok, decoded} ->
          {:ok, decoded}

        {:error, reason} ->
          {:error, EhKsef.Error.new(:signing, "invalid PEM certificate: #{inspect(reason)}")}
      end
    else
      case X509.Certificate.from_der(certificate) do
        {:ok, decoded} ->
          {:ok, decoded}

        {:error, reason} ->
          {:error, EhKsef.Error.new(:signing, "invalid DER certificate: #{inspect(reason)}")}
      end
    end
  end

  defp normalize_certificate(_certificate),
    do:
      {:error,
       EhKsef.Error.new(:signing, "the :certificate must be an X509.Certificate, DER or PEM")}

  @spec fetch_digest(keyword()) :: {:ok, atom()} | {:error, EhKsef.Error.t()}
  defp fetch_digest(opts) do
    digest = Keyword.get(opts, :digest, :sha256)

    if Map.has_key?(@digest_uris, digest) do
      {:ok, digest}
    else
      {:error,
       EhKsef.Error.new(
         :signing,
         "unsupported digest #{inspect(digest)}; use one of #{inspect(Map.keys(@digest_uris))}"
       )}
    end
  end

  @spec fetch_algorithm(keyword(), term()) :: {:ok, atom()} | {:error, EhKsef.Error.t()}
  defp fetch_algorithm(opts, key) do
    case Keyword.get(opts, :signature_algorithm, default_algorithm(key)) do
      algorithm when algorithm in [:rsa_pkcs1, :rsa_pss, :ecdsa] ->
        {:ok, algorithm}

      other ->
        {:error, EhKsef.Error.new(:signing, "unsupported signature algorithm #{inspect(other)}")}
    end
  end

  @spec default_algorithm(term()) :: atom()
  defp default_algorithm({:ECPrivateKey, _version, _key, _curve, _point}), do: :ecdsa
  defp default_algorithm({:ECPrivateKey, _version, _key, _curve, _point, _attrs}), do: :ecdsa
  defp default_algorithm(_key), do: :rsa_pkcs1

  @spec signature_uri(atom(), atom()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp signature_uri(algorithm, digest) do
    case Map.fetch(@signature_uris, {algorithm, digest}) do
      {:ok, uri} ->
        {:ok, uri}

      :error ->
        {:error,
         EhKsef.Error.new(
           :signing,
           "no XMLDSig URI for #{inspect(algorithm)} with #{inspect(digest)}"
         )}
    end
  end

  @spec digest_uri(atom()) :: String.t()
  defp digest_uri(digest), do: Map.fetch!(@digest_uris, digest)

  # --- Verification helpers -------------------------------------------------

  @spec extract(tuple(), charlist()) :: {:ok, tuple()} | {:error, EhKsef.Error.t()}
  defp extract(parsed, name) do
    case elements(parsed, name) do
      [element | _rest] -> {:ok, element}
      [] -> {:error, EhKsef.Error.new(:signing, "the document contains no <#{name}> element")}
    end
  end

  # The elements with a local name, in document order, the given one included. Not
  # `:xmerl_xpath`: its `local-name()` raises on a name that xmerl keeps as a charlist,
  # which is every name with a letter past U+00FF.
  @spec elements(tuple(), charlist()) :: [tuple()]
  defp elements(element, name) when elem(element, 0) == :xmlElement do
    nested = element |> elem(8) |> Enum.flat_map(&elements(&1, name))

    if local_name(element) == List.to_string(name), do: [element | nested], else: nested
  end

  defp elements(_other, _name), do: []

  @spec local_name(tuple()) :: String.t()
  defp local_name(element) do
    case elem(element, 3) do
      {_prefix, local} -> to_string(local)
      _no_prefix -> element |> elem(1) |> to_string()
    end
  end

  @spec text_of(tuple(), charlist()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp text_of(parsed, name) do
    with {:ok, element} <- extract(parsed, name) do
      text =
        element
        |> elem(8)
        |> Enum.flat_map(fn
          {:xmlText, _parents, _pos, _lang, value, _type} -> [List.to_string(value)]
          _other -> []
        end)
        |> Enum.join()
        |> String.trim()

      {:ok, text}
    end
  end

  @spec attribute(tuple(), atom()) :: String.t() | nil
  defp attribute(element, name) do
    element
    |> elem(7)
    |> Enum.find_value(fn
      {:xmlAttribute, ^name, _ns, _nsinfo, _namespace, _parents, _pos, _lang, value, _norm} ->
        List.to_string(value)

      _other ->
        nil
    end)
  end

  @spec parsed_algorithm(tuple()) :: {:ok, atom(), atom()} | {:error, EhKsef.Error.t()}
  defp parsed_algorithm(signed_info) do
    with {:ok, method} <- extract(signed_info, ~c"SignatureMethod") do
      method |> attribute(:Algorithm) |> algorithm_for_uri()
    end
  end

  @spec algorithm_for_uri(String.t() | nil) :: {:ok, atom(), atom()} | {:error, EhKsef.Error.t()}
  defp algorithm_for_uri(uri) do
    case Enum.find(@signature_uris, fn {_key, value} -> value == uri end) do
      {{algorithm, digest}, _uri} ->
        {:ok, algorithm, digest}

      nil ->
        {:error, EhKsef.Error.new(:signing, "unrecognized SignatureMethod #{inspect(uri)}")}
    end
  end

  @spec signature_value(tuple(), atom(), term()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  # Returned in whatever encoding the document carries: P1363 `r||s` for ECDSA,
  # PKCS#1 for RSA. `EhKsef.Crypto.Signature.verify/5` handles both.
  defp signature_value(parsed, _algorithm, _certificate) do
    with {:ok, encoded} <- text_of(parsed, ~c"SignatureValue") do
      decode_base64(encoded)
    end
  end

  @spec verify_document_digest(tuple(), tuple(), atom()) :: :ok | {:error, EhKsef.Error.t()}
  defp verify_document_digest(parsed, signed_info, digest) do
    with {:ok, stripped} <- strip_signature(parsed),
         {:ok, canonical} <- canonicalize(stripped),
         {:ok, expected} <- reference_digest(signed_info, "") do
      compare_digest(digest_b64(canonical, digest), expected, "the document")
    end
  end

  @spec digest_b64(binary(), atom()) :: String.t()
  defp digest_b64(data, digest), do: digest |> :crypto.hash(data) |> Base.encode64()

  @spec verify_properties_digest(tuple(), tuple(), atom()) :: :ok | {:error, EhKsef.Error.t()}
  defp verify_properties_digest(parsed, signed_info, digest) do
    with {:ok, properties} <- extract(parsed, ~c"SignedProperties"),
         {:ok, canonical} <- canonicalize(properties),
         reference = "#" <> to_string(attribute(properties, :Id)),
         {:ok, expected} <- reference_digest(signed_info, reference) do
      compare_digest(digest_b64(canonical, digest), expected, "xades:SignedProperties")
    end
  end

  @spec compare_digest(String.t(), String.t(), String.t()) :: :ok | {:error, EhKsef.Error.t()}
  defp compare_digest(actual, expected, what) do
    if actual == expected do
      :ok
    else
      {:error,
       EhKsef.Error.new(:signing, "the digest of #{what} does not match its ds:Reference")}
    end
  end

  @spec reference_digest(tuple(), String.t()) :: {:ok, String.t()} | {:error, EhKsef.Error.t()}
  defp reference_digest(signed_info, uri) do
    signed_info
    |> elements(~c"Reference")
    |> Enum.find(&(to_string(attribute(&1, :URI) || "") == uri))
    |> case do
      nil -> {:error, EhKsef.Error.new(:signing, "no ds:Reference with URI=#{inspect(uri)}")}
      reference -> text_of(reference, ~c"DigestValue")
    end
  end

  # Applies the enveloped-signature transform: the document without ds:Signature.
  @spec strip_signature(tuple()) :: {:ok, tuple()} | {:error, EhKsef.Error.t()}
  defp strip_signature(parsed) do
    content =
      parsed
      |> elem(8)
      |> Enum.reject(fn
        {:xmlElement, _name, _expanded, {~c"ds", ~c"Signature"}, _ns, _p, _pos, _a, _c, _l, _b,
         _f} ->
          true

        element when elem(element, 0) == :xmlElement ->
          element |> elem(1) |> to_string() |> String.ends_with?("Signature")

        _other ->
          false
      end)

    {:ok, put_elem(parsed, 8, content)}
  end

  @spec decode_base64(String.t()) :: {:ok, binary()} | {:error, EhKsef.Error.t()}
  defp decode_base64(encoded) do
    case encoded |> String.replace(~r/\s/, "") |> Base.decode64() do
      {:ok, decoded} ->
        {:ok, decoded}

      :error ->
        {:error, EhKsef.Error.new(:signing, "a Base64 value in the signature is malformed")}
    end
  end

  # --- Escaping -------------------------------------------------------------

  # Letters outside ASCII go in as character references. The signature is spliced into the
  # caller's own bytes, so in ASCII it reads the same whatever encoding the document
  # declares; canonicalization turns a reference back into its letter before the digest.
  @spec escape(String.t()) :: String.t()
  defp escape(text) do
    text
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace(~r/[^\x00-\x7F]/u, fn <<letter::utf8>> -> "&##{letter};" end)
  end

  @spec escape_attr(String.t()) :: String.t()
  defp escape_attr(text), do: text |> escape() |> String.replace("\"", "&quot;")
end
