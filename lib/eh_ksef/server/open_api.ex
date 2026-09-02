defmodule EhKsef.Server.OpenAPI do
  @moduledoc """
  The OpenAPI description the headless service serves at `GET /openapi.json`.

  This describes *this service*, not KSeF — for KSeF's own contract see
  [the official documentation](https://api.ksef.mf.gov.pl/docs/v2/index.html), a copy
  of which is bundled at `priv/openapi/ksef-v2.json`.

  It is hand-maintained rather than generated, so it is worth saying plainly: if you
  add a route to `EhKsef.Server.Router`, add it here too. A test asserts the two agree.
  """

  @doc """
  Returns the OpenAPI 3.1 document as a map, ready to encode as JSON.

  ## Examples

      iex> spec = EhKsef.Server.OpenAPI.spec()
      iex> spec["openapi"]
      "3.1.0"
      iex> Map.has_key?(spec["paths"], "/v1/invoices/query")
      true
  """
  @spec spec() :: map()
  def spec do
    %{
      "openapi" => "3.1.0",
      "info" => %{
        "title" => "KSeF headless service",
        "version" => EhKsef.version(),
        "description" =>
          "A JSON front end to the KSeF API v2, for systems not written in Elixir. " <>
            "Acts on behalf of the single taxpayer this instance is configured for."
      },
      "components" => %{
        "securitySchemes" => %{
          "bearer" => %{"type" => "http", "scheme" => "bearer"}
        }
      },
      "security" => [%{"bearer" => []}],
      "paths" => paths()
    }
  end

  @doc """
  Returns the paths this service documents, for cross-checking against the router.

  ## Examples

      iex> "/healthz" in EhKsef.Server.OpenAPI.documented_paths()
      true
  """
  @spec documented_paths() :: [String.t()]
  def documented_paths, do: Map.keys(paths())

  @spec paths() :: map()
  defp paths do
    %{
      "/healthz" => %{
        "get" => operation("Liveness check", security: false, response: "Service status")
      },
      "/openapi.json" => %{
        "get" => operation("This document", security: false, response: "OpenAPI description")
      },
      "/v1/status" => %{
        "get" => operation("The current KSeF session", response: "Session context and expiry")
      },
      "/v1/invoices/query" => %{
        "post" =>
          operation("Search invoice metadata",
            body: "Invoice query filters, in this service's snake_case field names",
            response: "A page of invoice metadata"
          )
      },
      "/v1/invoices/{ksef_number}" => %{
        "get" => operation("Download one invoice", response: "The invoice XML")
      },
      "/v1/invoices" => %{
        "post" =>
          operation("Issue one invoice",
            body: "The invoice XML",
            response:
              "Reference numbers, and — with ?wait=true — the KSeF number and UPO once accepted"
          )
      },
      "/v1/invoices/exports" => %{
        "post" =>
          operation("Start an invoice export",
            body: "Invoice query filters",
            response: "The export reference and the AES key needed to decrypt the package"
          )
      },
      "/v1/invoices/exports/{reference}" => %{
        "get" => operation("Export status", response: "Progress and, when ready, the part URLs")
      },
      "/v1/certificates" => %{
        "get" => operation("List KSeF certificates", response: "Certificate metadata")
      },
      "/v1/certificates/limits" => %{
        "get" =>
          operation("Certificate allowances", response: "Remaining requests and certificates")
      }
    }
  end

  @spec operation(String.t(), keyword()) :: map()
  defp operation(summary, opts) do
    %{
      "summary" => summary,
      "responses" => %{
        "200" => %{"description" => Keyword.get(opts, :response, "Success")},
        "4XX" => %{"description" => "RFC 7807 Problem Details"},
        "5XX" => %{"description" => "RFC 7807 Problem Details"}
      }
    }
    |> maybe_put("security", if(Keyword.get(opts, :security, true), do: nil, else: []))
    |> maybe_put("requestBody", request_body(Keyword.get(opts, :body)))
  end

  @spec request_body(String.t() | nil) :: map() | nil
  defp request_body(nil), do: nil

  defp request_body(description),
    do: %{"required" => true, "description" => description}

  @spec maybe_put(map(), String.t(), term()) :: map()
  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, value), do: Map.put(map, key, value)
end
