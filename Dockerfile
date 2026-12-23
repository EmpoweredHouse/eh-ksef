# Builds a release of the optional headless JSON service (`KSeF.Server`) and runs
# it. The library itself needs no container; this is for deployments that want to
# call KSeF over HTTP from something that is not Elixir.
#
#     docker build -t ksef .
#     docker run --rm -p 4000:4000 \
#       -e KSEF_SERVER_API_KEY=... -e KSEF_NIP=... -e KSEF_TOKEN=... ksef
#
# One container serves one taxpayer: it holds that taxpayer's live KSeF session
# and can issue invoices in their name. Keep it on a private network, behind
# something that terminates TLS.

# The runtime image must match the builder's base, or the release's NIFs are
# linked against a different glibc and OpenSSL.
ARG ELIXIR_VERSION=1.20.5
ARG OTP_VERSION=28.5.0.11
ARG DEBIAN_VERSION=trixie-20261218

FROM hexpm/elixir:${ELIXIR_VERSION}-erlang-${OTP_VERSION}-debian-${DEBIAN_VERSION}-slim AS builder

ENV MIX_ENV=prod

WORKDIR /app

RUN mix local.hex --force && mix local.rebar --force

# Dependencies first, so editing library code does not refetch and recompile them.
COPY mix.exs mix.lock ./
RUN mix deps.get --only prod && mix deps.compile

COPY config config
COPY lib lib
COPY priv priv

RUN mix release --overwrite

FROM debian:${DEBIAN_VERSION}-slim AS runtime

# `libssl` and `libncurses` are dynamically linked by OTP's crypto and terminal
# support; `ca-certificates` is what lets the release verify api.ksef.mf.gov.pl.
RUN apt-get update \
  && apt-get install -y --no-install-recommends \
       ca-certificates libssl3 libncurses6 locales curl \
  && rm -rf /var/lib/apt/lists/*

# Polish invoices carry Polish characters; a C locale would mangle them on the
# way through the runtime's IO.
RUN sed -i '/^# *pl_PL.UTF-8 UTF-8/s/^# *//' /etc/locale.gen && locale-gen
ENV LANG=pl_PL.UTF-8 LANGUAGE=pl_PL:pl LC_ALL=pl_PL.UTF-8

# Nothing here needs root, and the service reaches the network and reads a key.
RUN useradd --create-home --uid 1000 ksef
WORKDIR /home/ksef
USER ksef

COPY --from=builder --chown=ksef:ksef /app/_build/prod/rel/eh_ksef ./

ENV KSEF_SERVER_PORT=4000 KSEF_SERVER_IP=0.0.0.0
EXPOSE 4000

# `/healthz` is the one unauthenticated route, and it answers even while KSeF
# itself is unreachable — which is what a liveness probe should measure.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${KSEF_SERVER_PORT}/healthz" || exit 1

ENTRYPOINT ["/home/ksef/bin/eh_ksef"]
CMD ["start"]
