# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial project scaffolding.
- `KSeF.Types`, `KSeF.Limits` and `KSeF.Error` — shared types, documented protocol
  limits, and a single normalized error type covering RFC 7807 Problem Details,
  the legacy `exception` envelope, in-body `status.code` failures, HTML
  interstitials, and transport errors.
- `KSeF.Config` — validated, explicit configuration with pluggable modules for
  every I/O edge.
- `KSeF.HTTP` behaviour with a `Req`-based default that opts into Problem Details
  errors and never retries non-idempotent requests.
- `KSeF.Telemetry` — `[:ksef, :request, :*]` spans and an optional default logger.
- `KSeF.Crypto` behaviour and `KSeF.Crypto.Default` — AES-256-CBC with PKCS#7
  padding, RSAES-OAEP key wrapping, KSeF token sealing, and SHA-256 file metadata,
  all on OTP's `:crypto` and `:public_key`.
- `KSeF.KeyStore` behaviour with `KSeF.KeyStore.API` (fetches and caches Ministry
  of Finance certificates, handles key rotation) and `KSeF.KeyStore.Static` (for
  tests and pinned deployments).
