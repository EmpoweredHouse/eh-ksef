# Findings from dependencies, not from this library.
[
  # The `x509` package's own specs reference `X509.ASN1.record/1`, a type it
  # generates at compile time and that Dialyzer therefore cannot resolve. It is
  # pulled into our analysis because `EhKsef.Signer.TestCertificate` returns an
  # `X509.Certificate.t()`. Nothing here is actionable on our side.
  {"lib/x509/certificate.ex", :unknown_type}
]
