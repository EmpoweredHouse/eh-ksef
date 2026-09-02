defmodule EhKsef.Server.OpenAPI.Schemas do
  @moduledoc """
  The JSON Schemas behind `components.schemas` in the served OpenAPI description.

  These are what make the document worth generating a client from: without them a
  generator emits methods that take and return nothing. They describe the shapes
  `EhKsef.Server.View` actually renders, so every property here is camelCase.

  Two conventions worth knowing before reading them:

    * **Amounts are strings.** `Decimal` encodes as a JSON string, deliberately — a
      float would silently round money.
    * **Nullable is 3.1 syntax.** `"type": ["string", "null"]` rather than 3.0's
      `nullable: true`, because the document declares OpenAPI 3.1.

  Enum values are taken from `EhKsef.Server.Params`, which is what actually validates
  them, rather than repeated here where they could drift.
  """

  alias EhKsef.Server.Params

  @doc """
  Every named schema, keyed as it appears under `components.schemas`.

  ## Examples

      iex> schemas = EhKsef.Server.OpenAPI.Schemas.all()
      iex> schemas["Problem"]["required"]
      ["title", "status", "detail"]
  """
  @spec all() :: %{String.t() => map()}
  def all do
    %{
      "Problem" => problem(),
      "ProblemError" => problem_error(),
      "Health" => health(),
      "SessionStatus" => session_status(),
      "Context" => context(),
      "InvoiceQueryRequest" => invoice_query_request(),
      "DateRange" => date_range(),
      "InvoicePage" => invoice_page(),
      "InvoiceMetadata" => invoice_metadata(),
      "Party" => party(),
      "FormCode" => form_code(),
      "SubmissionResult" => submission_result(),
      "Upo" => upo(),
      "ExportStarted" => export_started(),
      "Encryption" => encryption(),
      "ExportStatus" => export_status(),
      "ExportPart" => export_part(),
      "CertificateList" => certificate_list(),
      "Certificate" => certificate(),
      "SubjectIdentifier" => subject_identifier(),
      "CertificateLimits" => certificate_limits(),
      "Allowance" => allowance()
    }
  end

  @doc """
  Looks up one schema by name, raising if it does not exist.

  ## Examples

      iex> EhKsef.Server.OpenAPI.Schemas.fetch!("Allowance")["type"]
      "object"
  """
  @spec fetch!(String.t()) :: map()
  def fetch!(name) do
    case Map.fetch(all(), name) do
      {:ok, schema} ->
        schema

      # `Map.fetch!/2` would print every schema in the message, which buries the one
      # fact that matters when a `$ref` goes stale.
      :error ->
        raise KeyError,
          message:
            "no schema named #{inspect(name)}. Known schemas: " <>
              (all() |> Map.keys() |> Enum.sort() |> Enum.join(", "))
    end
  end

  # --- Errors ---------------------------------------------------------------

  # Mirrors `EhKsef.Server.Router.send_problem/3` exactly. RFC 7807, the same format
  # KSeF itself uses, so a client already handling KSeF's errors handles these too.
  defp problem do
    object(
      %{
        "title" => %{
          "type" => "string",
          "description" => "The error kind, e.g. `validation`, `unauthorized`, `not_found`.",
          "examples" => ["validation"]
        },
        "status" => %{"type" => "integer", "examples" => [400]},
        "detail" => %{"type" => "string", "description" => "A human-readable explanation."},
        "code" => nullable("integer", "KSeF's own numeric error code, when it supplied one."),
        "traceId" => nullable("string", "KSeF's trace identifier, for support requests."),
        "errors" => %{
          "type" => "array",
          "description" => "Per-field failures, when the error carries them.",
          "items" => ref("ProblemError")
        }
      },
      required: ["title", "status", "detail"],
      description: "An RFC 7807 Problem Details document."
    )
  end

  defp problem_error do
    object(%{
      "code" => nullable("integer", "KSeF's numeric code for this individual failure."),
      "description" => nullable("string", "What failed.")
    })
  end

  # --- Service ---------------------------------------------------------------

  defp health do
    object(
      %{
        "status" => %{"type" => "string", "enum" => ["ok"]},
        "version" => %{"type" => "string", "examples" => ["0.1.0"]}
      },
      required: ["status", "version"],
      description: "Answers even while KSeF is unreachable: it measures this service."
    )
  end

  defp session_status do
    object(
      %{
        "context" => nullable_ref("Context", "The taxpayer this instance acts for."),
        "accessTokenValidUntil" =>
          nullable("string", "When the current access token expires.", format: "date-time"),
        "referenceNumber" => nullable("string", "The authentication reference number.")
      },
      description: "The KSeF session this instance currently holds."
    )
  end

  defp context do
    object(
      %{
        "type" => %{
          "type" => "string",
          "enum" => ["nip", "internal_id", "nip_vat_ue", "peppol_id"]
        },
        "value" => %{"type" => "string", "examples" => ["5265877635"]}
      },
      required: ["type", "value"]
    )
  end

  # --- Invoice query ---------------------------------------------------------

  # The accepted shape is narrower than `EhKsef.Invoices.Query` — the service exposes
  # the filters a REST client needs, not every filter KSeF supports.
  defp invoice_query_request do
    object(
      %{
        "subjectType" => %{
          "type" => "string",
          "enum" => Enum.sort(Params.subject_types()),
          "description" =>
            "How the authenticated context relates to the invoices. " <>
              "`Subject1` is sales, `Subject2` is purchases."
        },
        "dateRange" => ref("DateRange"),
        "ksefNumber" => %{"type" => "string", "description" => "Exact KSeF number."},
        "invoiceNumber" => %{"type" => "string", "description" => "Exact invoice number."},
        "sellerNip" => %{"type" => "string", "description" => "Filter by the seller's NIP."},
        "currencyCodes" => %{
          "type" => "array",
          "items" => %{"type" => "string"},
          "description" => "ISO 4217 codes.",
          "examples" => [["PLN", "EUR"]]
        },
        "pageOffset" => paging_integer("Zero-based page offset.", 0),
        "pageSize" => paging_integer("Results per page.", 100)
      },
      required: ["subjectType", "dateRange"],
      description:
        "Invoice search filters, in KSeF's own camelCase spelling, so a client that " <>
          "already speaks to KSeF needs no translation layer of its own."
    )
  end

  # Numeric strings are accepted as well as integers. That leniency is deliberate and
  # pinned by a test: a bad page size falls back to the default rather than failing a
  # search outright.
  defp paging_integer(description, default) do
    %{
      "type" => ["integer", "string"],
      "description" => description <> " A value that is not a number falls back to the default.",
      "default" => default
    }
  end

  defp date_range do
    object(
      %{
        "from" => %{
          "type" => "string",
          "format" => "date-time",
          "description" => "Start of the range, inclusive.",
          "examples" => ["2026-08-01T00:00:00Z"]
        },
        "to" => %{
          "type" => "string",
          "format" => "date-time",
          "description" => "End of the range. Omit for an open-ended search."
        },
        "dateType" => %{
          "type" => "string",
          "enum" => Enum.sort(Params.date_types()),
          "default" => "PermanentStorage",
          "description" =>
            "Which date to filter on. `PermanentStorage` is the only one that moves " <>
              "monotonically forward, and the only safe choice for incremental sync."
        }
      },
      required: ["from"],
      description: "KSeF rejects a range wider than roughly three months; see `EhKsef.Limits`."
    )
  end

  defp invoice_page do
    object(
      %{
        "invoices" => %{"type" => "array", "items" => ref("InvoiceMetadata")},
        "hasMore" => %{
          "type" => "boolean",
          "description" => "Whether a further page exists at the next offset."
        },
        "truncated" => %{
          "type" => "boolean",
          "description" =>
            "KSeF capped the result set. Narrow the range rather than paging further."
        },
        "permanentStorageHwmDate" =>
          nullable(
            "string",
            "The high-water mark to resume an incremental sync from.",
            format: "date-time"
          )
      },
      required: ["invoices", "hasMore", "truncated"]
    )
  end

  defp invoice_metadata do
    object(
      %{
        "ksefNumber" => %{
          "type" => "string",
          "examples" => ["5265877635-20260901-01ABCDEF1234-7A"]
        },
        "invoiceNumber" => nullable("string", "The number printed on the document."),
        "issueDate" => nullable("string", "The date printed on the invoice.", format: "date"),
        "invoicingDate" => nullable("string", "When KSeF accepted it.", format: "date-time"),
        "acquisitionDate" => nullable("string", "When it became visible.", format: "date-time"),
        "permanentStorageDate" =>
          nullable("string", "The incremental-sync cursor.", format: "date-time"),
        "seller" => nullable_ref("Party", "The selling party."),
        "buyer" => nullable_ref("Party", "The buying party."),
        "netAmount" => amount("The net total."),
        "grossAmount" => amount("The gross total."),
        "vatAmount" => amount("The VAT total."),
        "currency" => nullable("string", "ISO 4217 code."),
        "invoicingMode" => %{
          "type" => ["string", "null"],
          "enum" => ["online", "offline", nil],
          "description" => "Whether the invoice was issued online or in offline mode."
        },
        "invoiceType" =>
          nullable("string", "Document type, e.g. `vat`, `correction`, `advance`."),
        "formCode" => nullable_ref("FormCode", "The schema the invoice was issued under."),
        "selfInvoicing" => %{"type" => "boolean"},
        "hasAttachment" => %{"type" => "boolean"},
        "invoiceHash" => nullable("string", "SHA-256 of the invoice XML, Base64-encoded."),
        "hashOfCorrectedInvoice" => nullable("string", "Set on a correction.")
      },
      required: ["ksefNumber"]
    )
  end

  # Money is a string, not a number: `Decimal` encodes as one, and a JSON float would
  # silently round it.
  defp amount(description) do
    %{
      "type" => ["string", "null"],
      "description" => description <> " A decimal string, never a float, so it cannot round.",
      "examples" => ["1234.56"]
    }
  end

  defp party do
    object(%{
      "identifierType" => nullable("string", "How the party is identified, e.g. `nip`."),
      "identifier" => nullable("string", "The identifier value."),
      "name" => nullable("string", "The party's name.")
    })
  end

  defp form_code do
    object(%{
      "systemCode" => %{"type" => "string", "examples" => ["FA (3)"]},
      "schemaVersion" => %{"type" => "string", "examples" => ["1-0E"]},
      "value" => %{"type" => "string", "examples" => ["FA"]}
    })
  end

  # --- Sending ---------------------------------------------------------------

  # One object with optional fields rather than a `oneOf` over the waiting and
  # non-waiting cases: the `wait=true` response is a strict superset, and `oneOf`
  # generates awkward sealed-class hierarchies in most target languages.
  defp submission_result do
    object(
      %{
        "sessionReferenceNumber" => %{
          "type" => "string",
          "examples" => ["20260901-SE-ABC"]
        },
        "invoiceReferenceNumber" => %{
          "type" => "string",
          "examples" => ["20260901-EI-ABC"]
        },
        "status" => %{"type" => "string", "enum" => ["pending", "accepted", "rejected"]},
        "ksefNumber" =>
          nullable("string", "Present once KSeF has accepted the invoice.")
          |> Map.put("examples", ["5265877635-20260901-01ABCDEF1234-7A"]),
        "errors" => %{
          "type" => ["array", "null"],
          "items" => ref("ProblemError"),
          "description" => "Why KSeF rejected the invoice, when it did."
        },
        "upo" => nullable_ref("Upo", "The legal proof of issue, once available.")
      },
      required: ["sessionReferenceNumber", "invoiceReferenceNumber", "status"],
      description:
        "Without `wait=true` only the reference numbers and `status: \"pending\"` are " <>
          "returned and the caller polls; with it, the remaining fields are filled in."
    )
  end

  defp upo do
    object(
      %{
        "referenceNumber" => %{"type" => "string"},
        "xml" => %{
          "type" => "string",
          "description" => "The signed UPO document. This is the evidence; keep it."
        }
      },
      required: ["referenceNumber", "xml"],
      description: "Urzędowe Poświadczenie Odbioru — the official confirmation of receipt."
    )
  end

  # --- Exports ---------------------------------------------------------------

  defp export_started do
    object(
      %{
        "referenceNumber" => %{"type" => "string", "examples" => ["20260901-EX-ABC"]},
        "encryption" => ref("Encryption")
      },
      required: ["referenceNumber", "encryption"],
      description:
        "KSeF does not store the encryption key, so it is returned here and nowhere " <>
          "else. Without it the export package cannot be decrypted."
    )
  end

  defp encryption do
    object(
      %{
        "key" => %{"type" => "string", "description" => "AES-256 key, Base64-encoded."},
        "iv" => %{"type" => "string", "description" => "AES initialisation vector, Base64."}
      },
      required: ["key", "iv"]
    )
  end

  defp export_status do
    object(
      %{
        "referenceNumber" => %{"type" => "string"},
        "statusCode" => nullable("integer", "KSeF's own progress code."),
        "statusDescription" => nullable("string", "KSeF's description of that code."),
        "completedAt" =>
          nullable("string", "When the package became ready.", format: "date-time"),
        "expiresAt" => nullable("string", "After this the parts are gone.", format: "date-time"),
        "invoiceCount" => nullable("integer", "How many invoices the package holds."),
        "size" => nullable("integer", "Total size in bytes."),
        "parts" => %{
          "type" => "array",
          "items" => ref("ExportPart"),
          "description" => "Empty until the export completes."
        },
        "truncated" => %{"type" => "boolean", "description" => "KSeF capped the export."},
        "lastIssueDate" => nullable("string", "Latest issue date included.", format: "date"),
        "lastInvoicingDate" => nullable("string", "Latest invoicing date.", format: "date-time"),
        "lastPermanentStorageDate" =>
          nullable("string", "Latest permanent-storage date.", format: "date-time"),
        "permanentStorageHwmDate" =>
          nullable("string", "Resume an incremental export here.", format: "date-time")
      },
      required: ["referenceNumber", "parts", "truncated"]
    )
  end

  defp export_part do
    object(
      %{
        "ordinal" => %{"type" => "integer", "description" => "Reassemble parts in this order."},
        "name" => nullable("string", "The part's file name."),
        "method" => %{"type" => "string", "examples" => ["GET"]},
        "url" => %{
          "type" => "string",
          "format" => "uri",
          "description" => "A presigned URL on KSeF's storage host, not on this service."
        },
        "size" => nullable("integer", "Decrypted size in bytes."),
        "hash" => nullable("string", "SHA-256 of the decrypted part, Base64-encoded."),
        "encryptedSize" => nullable("integer", "Size as downloaded."),
        "encryptedHash" => nullable("string", "SHA-256 of the encrypted part."),
        "expiresAt" => nullable("string", "When the URL stops working.", format: "date-time")
      },
      required: ["ordinal", "method", "url"]
    )
  end

  # --- Certificates ----------------------------------------------------------

  defp certificate_list do
    object(
      %{
        "certificates" => %{"type" => "array", "items" => ref("Certificate")},
        "hasMore" => %{"type" => "boolean"}
      },
      required: ["certificates", "hasMore"]
    )
  end

  defp certificate do
    object(
      %{
        "serialNumber" => %{"type" => "string"},
        "name" => nullable("string", "The name given when the certificate was requested."),
        "type" => %{
          "type" => ["string", "null"],
          "enum" => ["authentication", "offline", nil],
          "description" => "`offline` certificates sign invoices issued without KSeF."
        },
        "status" => %{
          "type" => ["string", "null"],
          "enum" => ["active", "blocked", "revoked", "expired", nil]
        },
        "commonName" => nullable("string", "The certificate's CN."),
        "subjectIdentifier" => nullable_ref("SubjectIdentifier", "Who the certificate is for."),
        "validFrom" => nullable("string", "Start of validity.", format: "date-time"),
        "validTo" => nullable("string", "End of validity.", format: "date-time"),
        "lastUseDate" => nullable("string", "When it was last used.", format: "date-time"),
        "requestDate" => nullable("string", "When it was requested.", format: "date-time")
      },
      required: ["serialNumber"],
      description:
        "Metadata only. The certificate material itself comes from " <>
          "`EhKsef.Certificates.retrieve/3`, not from this listing."
    )
  end

  defp subject_identifier do
    object(
      %{
        "type" => %{"type" => "string", "enum" => ["nip", "pesel", "fingerprint"]},
        "value" => %{"type" => "string"}
      },
      required: ["type", "value"]
    )
  end

  defp certificate_limits do
    object(
      %{
        "canRequest" => %{
          "type" => "boolean",
          "description" =>
            "KSeF's own verdict. Prefer it to comparing the numbers yourself — other " <>
              "conditions feed into it."
        },
        "enrollment" => ref("Allowance"),
        "certificate" => ref("Allowance")
      },
      required: ["canRequest", "enrollment", "certificate"]
    )
  end

  defp allowance do
    object(
      %{
        "remaining" => %{"type" => "integer"},
        "limit" => %{"type" => "integer"}
      },
      required: ["remaining", "limit"]
    )
  end

  # --- Building blocks -------------------------------------------------------

  @spec object(map(), keyword()) :: map()
  defp object(properties, opts \\ []) do
    %{"type" => "object", "properties" => properties}
    |> put_unless_nil("required", Keyword.get(opts, :required))
    |> put_unless_nil("description", Keyword.get(opts, :description))
  end

  @spec ref(String.t()) :: map()
  defp ref(name), do: %{"$ref" => "#/components/schemas/#{name}"}

  # A `$ref` alongside sibling keywords is ignored by many tools, so a nullable
  # reference is expressed as a `oneOf` against the null type instead. This is the one
  # place `oneOf` is used: it maps to an optional field in every generator, unlike a
  # `oneOf` over response variants, which produces sealed-class hierarchies.
  @spec nullable_ref(String.t(), String.t()) :: map()
  defp nullable_ref(name, description) do
    %{"oneOf" => [ref(name), %{"type" => "null"}], "description" => description}
  end

  @spec nullable(String.t(), String.t(), keyword()) :: map()
  defp nullable(type, description, opts \\ []) do
    %{"type" => [type, "null"], "description" => description}
    |> put_unless_nil("format", Keyword.get(opts, :format))
  end

  @spec put_unless_nil(map(), String.t(), term()) :: map()
  defp put_unless_nil(map, _key, nil), do: map
  defp put_unless_nil(map, key, value), do: Map.put(map, key, value)
end
