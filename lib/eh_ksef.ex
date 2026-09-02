defmodule EhKsef do
  @moduledoc """
  A client for **KSeF** — Poland's *Krajowy System e-Faktur*, the national
  e-invoicing system — speaking version 2 of its API.

  It covers the three things an integration actually needs: authenticating,
  managing KSeF certificates, and fetching and sending invoices.

  ## Getting started

  Everything takes a `EhKsef.Config` as its first argument. There is no global state,
  so one VM can serve several environments and several taxpayers at once:

      config = EhKsef.Config.new(environment: :test)

  Authenticate to get a `EhKsef.Session`, then use it:

      credential = EhKsef.Credential.Certificate.new(nip: "5265877635", key: key, certificate: cert)
      {:ok, session} = EhKsef.Auth.authenticate(config, credential)

      {:ok, page} = EhKsef.Invoices.query_metadata(config, session, subject_type: :subject2)

  ## Where things live

  | Area | Module | KSeF endpoints |
  | --- | --- | --- |
  | Authentication and sessions | `EhKsef.Auth`, `EhKsef.Session` | `/auth/*` |
  | Credentials | `EhKsef.Credential.Certificate`, `EhKsef.Credential.KsefToken` | — |
  | KSeF certificates | `EhKsef.Certificates` | `/certificates/*` |
  | KSeF tokens | `EhKsef.Tokens` | `/tokens/*` |
  | Fetching invoices | `EhKsef.Invoices` | `/invoices/*` |
  | Sending invoices | `EhKsef.Sessions` | `/sessions/*` |
  | Invoice XML | `EhKsef.Invoice.Parser`, `EhKsef.Invoice.Builder` | — |
  | Errors | `EhKsef.Error` | — |
  | Protocol limits | `EhKsef.Limits` | `/limits/*` |

  ## Design

  Every I/O edge is a behaviour with a swappable default — HTTP transport, XAdES
  signing, cryptography, Ministry of Finance key retrieval, token persistence and
  rate limiting. That is what makes the library testable without a network and
  adaptable to an HSM or your own storage. See `EhKsef.Config` for the full list.

  Errors are always a `EhKsef.Error`, normalized from the several shapes KSeF uses.
  Observability is via `:telemetry`; the library never writes to your logs itself.
  See `EhKsef.Telemetry`.

  ## Environments

  `:test` accepts self-signed certificates and shares data between integrators, so
  never send real taxpayer data there. Only `:prod` issues invoices with legal
  force. See `EhKsef.Config.base_url/1`.

  ## Reference

    * [KSeF API v2 documentation](https://api.ksef.mf.gov.pl/docs/v2/index.html)
    * [Ministry of Finance integration guides](https://github.com/CIRFMF/ksef-api)
  """

  @doc """
  Builds a `EhKsef.Config`. A shorthand for `EhKsef.Config.new/1`.

  ## Examples

      iex> EhKsef.new(environment: :test).base_url
      "https://api-test.ksef.mf.gov.pl"
  """
  @spec new(keyword()) :: EhKsef.Config.t()
  defdelegate new(opts \\ []), to: EhKsef.Config

  @doc """
  Returns the version of this library.

  ## Examples

      iex> EhKsef.version() =~ ~r/^\\d+\\.\\d+\\.\\d+/
      true
  """
  @spec version() :: String.t()
  def version, do: Application.spec(:eh_ksef, :vsn) |> to_string()
end
