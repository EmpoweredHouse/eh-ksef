defmodule KSeF do
  @moduledoc """
  A client for **KSeF** — Poland's *Krajowy System e-Faktur*, the national
  e-invoicing system — speaking version 2 of its API.

  It covers the three things an integration actually needs: authenticating,
  managing KSeF certificates, and fetching and sending invoices.

  ## Getting started

  Everything takes a `KSeF.Config` as its first argument. There is no global state,
  so one VM can serve several environments and several taxpayers at once:

      config = KSeF.Config.new(environment: :test)

  Authenticate to get a `KSeF.Session`, then use it:

      credential = KSeF.Credential.Certificate.new(nip: "5265877635", key: key, certificate: cert)
      {:ok, session} = KSeF.Auth.authenticate(config, credential)

      {:ok, page} = KSeF.Invoices.query_metadata(config, session, subject_type: :subject2)

  ## Where things live

  | Area | Module | KSeF endpoints |
  | --- | --- | --- |
  | Authentication and sessions | `KSeF.Auth`, `KSeF.Session` | `/auth/*` |
  | Credentials | `KSeF.Credential.Certificate`, `KSeF.Credential.KsefToken` | — |
  | KSeF certificates | `KSeF.Certificates` | `/certificates/*` |
  | Fetching invoices | `KSeF.Invoices` | `/invoices/*` |
  | Sending invoices | `KSeF.Sessions` | `/sessions/*` |
  | Invoice XML | `KSeF.Invoice.Parser`, `KSeF.Invoice.Builder` | — |
  | Errors | `KSeF.Error` | — |
  | Protocol limits | `KSeF.Limits` | `/limits/*` |

  ## Design

  Every I/O edge is a behaviour with a swappable default — HTTP transport, XAdES
  signing, cryptography, Ministry of Finance key retrieval, token persistence and
  rate limiting. That is what makes the library testable without a network and
  adaptable to an HSM or your own storage. See `KSeF.Config` for the full list.

  Errors are always a `KSeF.Error`, normalized from the several shapes KSeF uses.
  Observability is via `:telemetry`; the library never writes to your logs itself.
  See `KSeF.Telemetry`.

  ## Environments

  `:test` accepts self-signed certificates and shares data between integrators, so
  never send real taxpayer data there. Only `:prod` issues invoices with legal
  force. See `KSeF.Config.base_url/1`.

  ## Reference

    * [KSeF API v2 documentation](https://api.ksef.mf.gov.pl/docs/v2/index.html)
    * [Ministry of Finance integration guides](https://github.com/CIRFMF/ksef-api)
  """

  @doc """
  Builds a `KSeF.Config`. A shorthand for `KSeF.Config.new/1`.

  ## Examples

      iex> KSeF.new(environment: :test).base_url
      "https://api-test.ksef.mf.gov.pl"
  """
  @spec new(keyword()) :: KSeF.Config.t()
  defdelegate new(opts \\ []), to: KSeF.Config

  @doc """
  Returns the version of this library.

  ## Examples

      iex> KSeF.version() =~ ~r/^\\d+\\.\\d+\\.\\d+/
      true
  """
  @spec version() :: String.t()
  def version, do: Application.spec(:ksef, :vsn) |> to_string()
end
