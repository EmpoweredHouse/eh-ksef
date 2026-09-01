# Integration tests hit the real KSeF TEST environment over the network and are
# excluded by default. Run them with `mix test.integration`.
ExUnit.start(exclude: [:integration])

# Mocks for every behaviour the library exposes, so a test can replace any single
# I/O edge without standing up the others. See `KSeF.Config` for what each does.
Mox.defmock(KSeF.HTTP.Mock, for: KSeF.HTTP)
Mox.defmock(KSeF.RateLimiter.Mock, for: KSeF.RateLimiter)
