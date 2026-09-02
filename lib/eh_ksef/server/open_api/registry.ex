defmodule EhKsef.Server.OpenAPI.Registry do
  @moduledoc """
  Every operation the headless service serves, declared once.

  `EhKsef.Server.OpenAPI` renders these as an OpenAPI document, so the served contract
  and the routes cannot describe different services. A test compares `:route` against
  `EhKsef.Server.Router`'s source in both directions.

  `:route` is the `Plug.Router` pattern (`/v1/invoices/:ksef_number`) and `:path` the
  OpenAPI template (`/v1/invoices/{ksefNumber}`). Both are written out rather than one
  derived from the other: the drift test compares `:route` against the router, and a
  derived value would make that test check itself.
  """

  @typedoc "A schema, referenced from `EhKsef.Server.OpenAPI.Schemas` or written inline."
  @type schema_ref :: {:ref, String.t()} | map()

  @typedoc "One query or path parameter."
  @type parameter :: %{
          name: String.t(),
          in: :query | :path,
          required?: boolean(),
          description: String.t(),
          schema: map()
        }

  @typedoc "A request body: its media type, schema, and an example worth showing."
  @type request_body :: %{
          required?: boolean(),
          media_type: String.t(),
          schema: schema_ref(),
          description: String.t(),
          example: term()
        }

  @typedoc "A successful response."
  @type response :: %{
          description: String.t(),
          media_type: String.t(),
          schema: schema_ref()
        }

  @typedoc "One HTTP operation: how it is documented, and how it is validated."
  @type operation :: %{
          id: String.t(),
          method: :get | :post,
          route: String.t(),
          path: String.t(),
          summary: String.t(),
          description: String.t(),
          public?: boolean(),
          parameters: [parameter()],
          request_body: request_body() | nil,
          responses: %{pos_integer() => response()},
          errors: [atom()]
        }

  # Every authenticated route can fail these ways: the bearer check, the session the
  # router needs before it can call anything, and whatever KSeF itself returns.
  @authenticated_errors [
    :unauthorized,
    :forbidden,
    :not_found,
    :rate_limited,
    :misconfigured,
    :upstream,
    :session_unavailable,
    :timeout
  ]

  @doc """
  Every operation, in the order they should appear in the document.

  ## Examples

      iex> operations = EhKsef.Server.OpenAPI.Registry.operations()
      iex> Enum.find(operations, &(&1.id == "queryInvoices")).method
      :post
  """
  @spec operations() :: [operation()]
  def operations do
    [
      health(),
      openapi(),
      docs(),
      docs_asset(),
      status(),
      query_invoices(),
      get_invoice(),
      send_invoice(),
      start_export(),
      export_status(),
      list_certificates(),
      certificate_limits()
    ]
  end

  @doc """
  Looks up one operation by method and matched route.

  Takes the `Plug.Router` pattern rather than the OpenAPI template, so a caller can
  pass `Plug.Router.match_path/1` straight through.

  ## Examples

      iex> {:ok, operation} = EhKsef.Server.OpenAPI.Registry.fetch(:get, "/v1/certificates")
      iex> operation.id
      "listCertificates"

      iex> EhKsef.Server.OpenAPI.Registry.fetch(:get, "/nope")
      :error
  """
  @spec fetch(atom(), String.t()) :: {:ok, operation()} | :error
  def fetch(method, route) do
    case Enum.find(operations(), &(&1.method == method and &1.route == route)) do
      nil -> :error
      operation -> {:ok, operation}
    end
  end

  @doc """
  Maps each path parameter's documented name to the key `Plug.Router` puts it under.

  The document calls it `ksefNumber`; `conn.path_params` calls it `ksef_number`. Rather
  than declaring the pairing a third time, it is read off `:route` and `:path`
  positionally — a test already asserts the two have the same shape.

  ## Examples

      iex> {:ok, operation} = EhKsef.Server.OpenAPI.Registry.fetch(:get, "/v1/invoices/:ksef_number")
      iex> EhKsef.Server.OpenAPI.Registry.path_param_keys(operation)
      %{"ksefNumber" => "ksef_number"}
  """
  @spec path_param_keys(operation()) :: %{String.t() => String.t()}
  def path_param_keys(operation) do
    operation.route
    |> String.split("/")
    |> Enum.zip(String.split(operation.path, "/"))
    |> Enum.flat_map(fn
      {":" <> plug_key, "{" <> templated} -> [{String.trim_trailing(templated, "}"), plug_key}]
      {_static, _same} -> []
    end)
    |> Map.new()
  end

  # --- Public routes ---------------------------------------------------------

  defp health do
    %{
      id: "health",
      method: :get,
      route: "/healthz",
      path: "/healthz",
      summary: "Liveness check",
      description:
        "Answers even while KSeF itself is unreachable, so it measures this service " <>
          "rather than the Ministry's.",
      public?: true,
      parameters: [],
      request_body: nil,
      responses: %{200 => json("Service status", "Health")},
      errors: []
    }
  end

  defp openapi do
    %{
      id: "openapi",
      method: :get,
      route: "/openapi.json",
      path: "/openapi.json",
      summary: "This document",
      description:
        "Unauthenticated, because the service's own contract is not a secret and a " <>
          "client needs it to generate stubs.",
      public?: true,
      parameters: [],
      request_body: nil,
      responses: %{
        200 => %{
          description: "The OpenAPI description of this service",
          media_type: "application/json",
          schema: %{"type" => "object"}
        }
      },
      errors: []
    }
  end

  defp docs do
    %{
      id: "docs",
      method: :get,
      route: "/docs",
      path: "/docs",
      summary: "Browsable API reference",
      description:
        "Renders this document as a reference page. The renderer is served from this " <>
          "host rather than a CDN, so it works on a network with no outbound access. " <>
          "Returns 404 unless `config :eh_ksef, EhKsef.Server, docs: true` is set.",
      public?: true,
      parameters: [],
      request_body: nil,
      responses: %{
        200 => %{
          description: "The reference page",
          media_type: "text/html",
          schema: %{"type" => "string"}
        }
      },
      errors: [:not_found]
    }
  end

  defp docs_asset do
    %{
      id: "docsAsset",
      method: :get,
      route: "/docs/redoc.standalone.js",
      path: "/docs/redoc.standalone.js",
      summary: "The vendored reference renderer",
      description:
        "Served from this host so `/docs` needs no outbound network access. Documented " <>
          "because it is a route, not because a client should call it directly.",
      public?: true,
      parameters: [],
      request_body: nil,
      responses: %{
        200 => %{
          description: "The renderer bundle",
          media_type: "application/javascript",
          schema: %{"type" => "string"}
        }
      },
      errors: [:not_found]
    }
  end

  # --- Session ---------------------------------------------------------------

  defp status do
    %{
      id: "status",
      method: :get,
      route: "/v1/status",
      path: "/v1/status",
      summary: "The current KSeF session",
      description:
        "The taxpayer this instance acts for, and when its access token expires. " <>
          "The session is refreshed in the background; this reports it, it does not " <>
          "drive it.",
      public?: false,
      parameters: [],
      request_body: nil,
      responses: %{200 => json("Session context and expiry", "SessionStatus")},
      errors: @authenticated_errors
    }
  end

  # --- Invoices --------------------------------------------------------------

  defp query_invoices do
    %{
      id: "queryInvoices",
      method: :post,
      route: "/v1/invoices/query",
      path: "/v1/invoices/query",
      summary: "Search invoice metadata",
      description:
        "Filters use KSeF's own camelCase spelling, so a client that already speaks " <>
          "to KSeF needs no translation layer of its own. Paging is read from the " <>
          "same body.\n\nFor incremental sync use `dateType: \"PermanentStorage\"` " <>
          "and resume from `permanentStorageHwmDate`: it is the only date that moves " <>
          "monotonically forward, so a sync keyed on the others silently misses " <>
          "invoices that arrive late.",
      public?: false,
      parameters: [],
      request_body: %{
        required?: true,
        media_type: "application/json",
        schema: {:ref, "InvoiceQueryRequest"},
        description: "The search filters and paging.",
        example: %{
          "subjectType" => "Subject2",
          "dateRange" => %{
            "dateType" => "PermanentStorage",
            "from" => "2026-08-01T00:00:00Z"
          },
          "pageSize" => 100
        }
      },
      responses: %{200 => json("A page of invoice metadata", "InvoicePage")},
      errors: [:validation | @authenticated_errors]
    }
  end

  defp get_invoice do
    %{
      id: "getInvoice",
      method: :get,
      route: "/v1/invoices/:ksef_number",
      path: "/v1/invoices/{ksefNumber}",
      summary: "Download one invoice",
      description: "Returns the invoice XML exactly as KSeF stores it, unmodified.",
      public?: false,
      parameters: [
        %{
          name: "ksefNumber",
          in: :path,
          required?: true,
          description: "The invoice's KSeF number.",
          schema: %{
            "type" => "string",
            "examples" => ["5265877635-20260901-01ABCDEF1234-7A"]
          }
        }
      ],
      request_body: nil,
      responses: %{
        200 => %{
          description: "The invoice XML",
          media_type: "application/xml",
          schema: %{"type" => "string"}
        }
      },
      errors: @authenticated_errors
    }
  end

  defp send_invoice do
    %{
      id: "sendInvoice",
      method: :post,
      route: "/v1/invoices",
      path: "/v1/invoices",
      summary: "Issue one invoice",
      description:
        "Opens a session, sends the invoice and closes the session, so a REST client " <>
          "does not have to orchestrate any of that. The session is always closed: " <>
          "the UPO, the legal proof of issue, is only generated on close.\n\n" <>
          "With `wait=true` this blocks until KSeF finishes validating, which can " <>
          "take minutes; without it the reference numbers come back immediately with " <>
          "`status: \"pending\"` and the caller polls.",
      public?: false,
      parameters: [
        %{
          name: "wait",
          in: :query,
          required?: false,
          description:
            "Block until KSeF has validated the invoice, and return the KSeF number " <>
              "and UPO. Can take minutes.",
          schema: %{"type" => "string", "enum" => ["true", "false", "1", "0"]}
        },
        %{
          name: "formCode",
          in: :query,
          required?: false,
          description: "The invoice schema to send under.",
          schema: %{
            "type" => "string",
            "enum" => ["FA(3)", "FA(2)", "fa2", "FA_RR"],
            "default" => "FA(3)"
          }
        }
      ],
      request_body: %{
        required?: true,
        media_type: "application/xml",
        schema: %{"type" => "string"},
        description: "The invoice XML.",
        example: "<Faktura xmlns=\"...\"><P_2>FV/2026/09/001</P_2></Faktura>"
      },
      responses: %{200 => json("The submission outcome", "SubmissionResult")},
      errors: [:validation | @authenticated_errors]
    }
  end

  defp start_export do
    %{
      id: "startExport",
      method: :post,
      route: "/v1/invoices/exports",
      path: "/v1/invoices/exports",
      summary: "Start an invoice export",
      description:
        "Exports run asynchronously; poll `/v1/invoices/exports/{reference}` for the " <>
          "part URLs. The AES key is returned here and nowhere else, because KSeF " <>
          "does not store it — without it the package cannot be decrypted.",
      public?: false,
      parameters: [],
      request_body: %{
        required?: true,
        media_type: "application/json",
        schema: {:ref, "InvoiceQueryRequest"},
        description: "The same filters `/v1/invoices/query` takes.",
        example: %{
          "subjectType" => "Subject1",
          "dateRange" => %{"dateType" => "Issue", "from" => "2026-08-01T00:00:00Z"}
        }
      },
      responses: %{200 => json("The export reference and its encryption key", "ExportStarted")},
      errors: [:validation | @authenticated_errors]
    }
  end

  defp export_status do
    %{
      id: "exportStatus",
      method: :get,
      route: "/v1/invoices/exports/:reference",
      path: "/v1/invoices/exports/{reference}",
      summary: "Export status",
      description:
        "`parts` is empty until the export completes. The part URLs are presigned " <>
          "and point at KSeF's storage host, not at this service, and they expire.",
      public?: false,
      parameters: [
        %{
          name: "reference",
          in: :path,
          required?: true,
          description: "The reference number returned when the export was started.",
          schema: %{"type" => "string", "examples" => ["20260901-EX-ABC"]}
        }
      ],
      request_body: nil,
      responses: %{200 => json("Progress and, when ready, the part URLs", "ExportStatus")},
      errors: @authenticated_errors
    }
  end

  # --- Certificates ----------------------------------------------------------

  defp list_certificates do
    %{
      id: "listCertificates",
      method: :get,
      route: "/v1/certificates",
      path: "/v1/certificates",
      summary: "List KSeF certificates",
      description:
        "Metadata only. The certificate material itself is fetched separately, so a " <>
          "listing never carries private key material or DER bytes.",
      public?: false,
      parameters: [],
      request_body: nil,
      responses: %{200 => json("Certificate metadata", "CertificateList")},
      errors: @authenticated_errors
    }
  end

  defp certificate_limits do
    %{
      id: "certificateLimits",
      method: :get,
      route: "/v1/certificates/limits",
      path: "/v1/certificates/limits",
      summary: "Certificate allowances",
      description:
        "How many certificate requests and certificates remain. Check `canRequest` " <>
          "rather than comparing the numbers yourself — other conditions feed into it.",
      public?: false,
      parameters: [],
      request_body: nil,
      responses: %{200 => json("Remaining requests and certificates", "CertificateLimits")},
      errors: @authenticated_errors
    }
  end

  # --- Helpers ---------------------------------------------------------------

  @spec json(String.t(), String.t()) :: response()
  defp json(description, schema) do
    %{description: description, media_type: "application/json", schema: {:ref, schema}}
  end
end
