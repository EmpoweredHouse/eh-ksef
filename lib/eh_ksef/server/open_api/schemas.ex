defmodule EhKsef.Server.OpenAPI.Schemas do
  @moduledoc """
  The JSON Schemas behind `components.schemas` in the served OpenAPI description.

  These are what make the document worth generating a client from: without them a
  generator emits methods that take and return nothing. They describe the shapes
  `EhKsef.Server.JSON` actually renders, so every property here is snake_case —
  this service's own contract, matching the Elixir API rather than KSeF's camelCase.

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
        "trace_id" => nullable("string", "KSeF's trace identifier, for support requests."),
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
        "access_token_valid_until" =>
          nullable("string", "When the current access token expires.", format: "date-time"),
        "reference_number" => nullable("string", "The authentication reference number.")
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
        "subject_type" => %{
          "type" => "string",
          "enum" => Enum.sort(Params.subject_types()),
          "description" =>
            "How the authenticated context relates to the invoices. `subject1` is " <>
              "sales, `subject2` is purchases. KSeF's own spelling is accepted too."
        },
        "date_range" => ref("DateRange"),
        "ksef_number" => %{"type" => "string", "description" => "Exact KSeF number."},
        "invoice_number" => %{"type" => "string", "description" => "Exact invoice number."},
        "seller_nip" => %{"type" => "string", "description" => "Filter by the seller's NIP."},
        "currency_codes" => %{
          "type" => "array",
          "items" => %{"type" => "string"},
          "description" => "ISO 4217 codes.",
          "examples" => [["PLN", "EUR"]]
        },
        "page_offset" => paging_integer("Zero-based page offset.", 0),
        "page_size" => paging_integer("Results per page.", 100)
      },
      required: ["subject_type", "date_range"],
      description:
        "Invoice search filters. Field names are this service's own, in snake_case; enum " <>
          "values are accepted in KSeF's spelling too, because a client that copied one " <>
          "out of the Ministry's documentation is not making a mistake."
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
        "date_type" => %{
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
        "has_more" => %{
          "type" => "boolean",
          "description" => "Whether a further page exists at the next offset."
        },
        "truncated" => %{
          "type" => "boolean",
          "description" =>
            "KSeF capped the result set. Narrow the range rather than paging further."
        },
        "permanent_storage_hwm_date" =>
          nullable(
            "string",
            "The high-water mark to resume an incremental sync from.",
            format: "date-time"
          )
      },
      required: ["invoices", "has_more", "truncated"]
    )
  end

  defp invoice_metadata do
    object(
      %{
        "ksef_number" => %{
          "type" => "string",
          "examples" => ["5265877635-20260901-01ABCDEF1234-7A"]
        },
        "invoice_number" => nullable("string", "The number printed on the document."),
        "issue_date" => nullable("string", "The date printed on the invoice.", format: "date"),
        "invoicing_date" => nullable("string", "When KSeF accepted it.", format: "date-time"),
        "acquisition_date" => nullable("string", "When it became visible.", format: "date-time"),
        "permanent_storage_date" =>
          nullable("string", "The incremental-sync cursor.", format: "date-time"),
        "seller" => nullable_ref("Party", "The selling party."),
        "buyer" => nullable_ref("Party", "The buying party."),
        "net_amount" => amount("The net total."),
        "gross_amount" => amount("The gross total."),
        "vat_amount" => amount("The VAT total."),
        "currency" => nullable("string", "ISO 4217 code."),
        "invoicing_mode" =>
          nullable(
            "string",
            "`online` or `offline`; a mode this release does not know arrives as KSeF's " <>
              "own word.",
            examples: ["online", "offline"]
          ),
        "invoice_type" =>
          nullable(
            "string",
            "Document type, e.g. `vat`, `correction`, `advance`; a type this release does " <>
              "not know arrives as KSeF's own word, e.g. `VatXyz`."
          ),
        "form_code" => nullable_ref("FormCode", "The schema the invoice was issued under."),
        "self_invoicing" => %{"type" => "boolean"},
        "has_attachment" => %{"type" => "boolean"},
        "invoice_hash" => nullable("string", "SHA-256 of the invoice XML, Base64-encoded."),
        "hash_of_corrected_invoice" => nullable("string", "Set on a correction.")
      },
      required: ["ksef_number"]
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
      "identifier_type" =>
        nullable(
          "string",
          "How the party is identified: `nip`, `vat_ue`, `other` or `none`; a kind this " <>
            "release does not know arrives as KSeF's own word.",
          examples: ["nip", "vat_ue"]
        ),
      "identifier" => nullable("string", "The identifier value."),
      "name" => nullable("string", "The party's name.")
    })
  end

  defp form_code do
    object(%{
      "system_code" => %{"type" => "string", "examples" => ["FA (3)"]},
      "schema_version" => %{"type" => "string", "examples" => ["1-0E"]},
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
        "session_reference_number" => %{
          "type" => "string",
          "examples" => ["20260901-SE-ABC"]
        },
        "invoice_reference_number" => %{
          "type" => "string",
          "examples" => ["20260901-EI-ABC"]
        },
        "status" => %{"type" => "string", "enum" => ["pending", "accepted", "rejected"]},
        "ksef_number" =>
          nullable("string", "Present once KSeF has accepted the invoice.")
          |> Map.put("examples", ["5265877635-20260901-01ABCDEF1234-7A"]),
        "errors" => %{
          "type" => ["array", "null"],
          "items" => ref("ProblemError"),
          "description" => "Why KSeF rejected the invoice, when it did."
        },
        "upo" => nullable_ref("Upo", "The legal proof of issue, once available.")
      },
      required: ["session_reference_number", "invoice_reference_number", "status"],
      description:
        "Without `wait=true` only the reference numbers and `status: \"pending\"` are " <>
          "returned and the caller polls; with it, the remaining fields are filled in."
    )
  end

  defp upo do
    object(
      %{
        "reference_number" => %{"type" => "string"},
        "xml" => %{
          "type" => "string",
          "description" => "The signed UPO document. This is the evidence; keep it."
        }
      },
      required: ["reference_number", "xml"],
      description: "Urzędowe Poświadczenie Odbioru — the official confirmation of receipt."
    )
  end

  # --- Exports ---------------------------------------------------------------

  defp export_started do
    object(
      %{
        "reference_number" => %{"type" => "string", "examples" => ["20260901-EX-ABC"]},
        "encryption" => ref("Encryption")
      },
      required: ["reference_number", "encryption"],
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
        "reference_number" => %{"type" => "string"},
        "status_code" => nullable("integer", "KSeF's own progress code."),
        "status_description" => nullable("string", "KSeF's description of that code."),
        "completed_at" =>
          nullable("string", "When the package became ready.", format: "date-time"),
        "expires_at" => nullable("string", "After this the parts are gone.", format: "date-time"),
        "invoice_count" => nullable("integer", "How many invoices the package holds."),
        "size" => nullable("integer", "Total size in bytes."),
        "parts" => %{
          "type" => "array",
          "items" => ref("ExportPart"),
          "description" => "Empty until the export completes."
        },
        "truncated" => %{"type" => "boolean", "description" => "KSeF capped the export."},
        "last_issue_date" => nullable("string", "Latest issue date included.", format: "date"),
        "last_invoicing_date" =>
          nullable("string", "Latest invoicing date.", format: "date-time"),
        "last_permanent_storage_date" =>
          nullable("string", "Latest permanent-storage date.", format: "date-time"),
        "permanent_storage_hwm_date" =>
          nullable("string", "Resume an incremental export here.", format: "date-time")
      },
      required: ["reference_number", "parts", "truncated"]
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
        "encrypted_size" => nullable("integer", "Size as downloaded."),
        "encrypted_hash" => nullable("string", "SHA-256 of the encrypted part."),
        "expires_at" => nullable("string", "When the URL stops working.", format: "date-time")
      },
      required: ["ordinal", "method", "url"]
    )
  end

  # --- Certificates ----------------------------------------------------------

  defp certificate_list do
    object(
      %{
        "certificates" => %{"type" => "array", "items" => ref("Certificate")},
        "has_more" => %{"type" => "boolean"}
      },
      required: ["certificates", "has_more"]
    )
  end

  defp certificate do
    object(
      %{
        "serial_number" => %{"type" => "string"},
        "name" => nullable("string", "The name given when the certificate was requested."),
        "type" =>
          nullable(
            "string",
            "`authentication` or `offline`; `offline` certificates sign invoices issued " <>
              "without KSeF. A type this release does not know arrives as KSeF's own word.",
            examples: ["authentication", "offline"]
          ),
        "status" =>
          nullable(
            "string",
            "`active`, `blocked`, `revoked` or `expired`; a state this release does not " <>
              "know arrives as KSeF's own word, so only `active` means usable.",
            examples: ["active", "revoked"]
          ),
        "common_name" => nullable("string", "The certificate's CN."),
        "subject_identifier" => nullable_ref("SubjectIdentifier", "Who the certificate is for."),
        "valid_from" => nullable("string", "Start of validity.", format: "date-time"),
        "valid_to" => nullable("string", "End of validity.", format: "date-time"),
        "last_use_date" => nullable("string", "When it was last used.", format: "date-time"),
        "request_date" => nullable("string", "When it was requested.", format: "date-time")
      },
      required: ["serial_number"],
      description:
        "Metadata only. The certificate material itself comes from " <>
          "`EhKsef.Certificates.retrieve/3`, not from this listing."
    )
  end

  defp subject_identifier do
    object(
      %{
        "type" =>
          nullable(
            "string",
            "`nip`, `pesel` or `fingerprint`; a kind this release does not know arrives as " <>
              "KSeF's own word.",
            examples: ["nip", "pesel"]
          ),
        "value" => %{"type" => "string"}
      },
      required: ["type", "value"]
    )
  end

  defp certificate_limits do
    object(
      %{
        "can_request" => %{
          "type" => "boolean",
          "description" =>
            "KSeF's own verdict. Prefer it to comparing the numbers yourself — other " <>
              "conditions feed into it."
        },
        "enrollment" => ref("Allowance"),
        "certificate" => ref("Allowance")
      },
      required: ["can_request", "enrollment", "certificate"]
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
    |> put_unless_nil("examples", Keyword.get(opts, :examples))
  end

  @spec put_unless_nil(map(), String.t(), term()) :: map()
  defp put_unless_nil(map, _key, nil), do: map
  defp put_unless_nil(map, key, value), do: Map.put(map, key, value)
end
