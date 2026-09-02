# Integration tests hit the real KSeF TEST environment over the network and are
# excluded by default. Run them with `mix test.integration`.
ExUnit.start(exclude: [:integration])

# Mocks for every behaviour the library exposes, so a test can replace any single
# I/O edge without standing up the others. See `EhKsef.Config` for what each does.
Mox.defmock(EhKsef.HTTP.Mock, for: EhKsef.HTTP)
Mox.defmock(EhKsef.RateLimiter.Mock, for: EhKsef.RateLimiter)
