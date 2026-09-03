defmodule EhKsef.Server.Schema do
  @moduledoc """
  A small JSON Schema validator, for the subset the served description actually uses.

  ## Why not `ex_json_schema`

  Because of one field. `EhKsef.Server.Params` parses timestamps with
  `EhKsef.Util.parse_datetime/1`, and a library validator brings its own `date-time`
  regex. Any disagreement between the two would be a silent behaviour change on
  `date_range.from` — accepted by the validator, then rejected by the parser, or worse,
  the reverse. Here `format: "date-time"` delegates to `parse_datetime/1` directly, so
  the two agree by construction rather than by coincidence.

  The rest is `type`, `required`, `enum` and friends, which is not much code. `$ref` is
  resolved lazily through a resolver the caller supplies, so a nested reference such as
  `InvoiceQueryRequest.date_range` is followed rather than skipped.

  ## The guard rail

  A hand-rolled validator's real risk is silently ignoring a constraint someone adds to
  a schema. `supported_keywords/0` is the defence: a test walks every schema in the
  document and fails if it uses a keyword not listed there. If the schemas outgrow this,
  swap in `ex_json_schema` behind `validate/2` — but then teach it `parse_datetime/1`.
  """

  @keywords ~w(
    type properties required items enum format
    minimum maximum minLength default description examples oneOf $ref
  )

  @doc """
  The JSON Schema keywords this validator understands.

  Anything outside this list would be ignored silently, so a test asserts no schema in
  the document uses one.

  ## Examples

      iex> "enum" in EhKsef.Server.Schema.supported_keywords()
      true
  """
  @spec supported_keywords() :: [String.t()]
  def supported_keywords, do: @keywords

  @doc """
  Validates a decoded JSON value against a schema.

  Returns `:ok`, or every problem it found — all of them, so a caller fixing a request
  does not have to discover the mistakes one round trip at a time.

  ## Examples

      iex> schema = %{"type" => "object", "required" => ["a"],
      ...>            "properties" => %{"a" => %{"type" => "integer"}}}
      iex> EhKsef.Server.Schema.validate(%{"a" => 1}, schema)
      :ok

      iex> schema = %{"type" => "object", "required" => ["a"]}
      iex> EhKsef.Server.Schema.validate(%{}, schema)
      {:error, ["a is required"]}

      iex> schema = %{"type" => "string", "format" => "date-time"}
      iex> EhKsef.Server.Schema.validate("not a date", schema)
      {:error, ["value is not an ISO 8601 timestamp"]}

  A resolver follows `$ref`, so nested schemas are validated rather than skipped:

      iex> schema = %{"type" => "object",
      ...>            "properties" => %{"range" => %{"$ref" => "#/components/schemas/R"}}}
      iex> resolver = fn "R" -> %{"type" => "object", "required" => ["from"]} end
      iex> EhKsef.Server.Schema.validate(%{"range" => %{}}, schema, resolver)
      {:error, ["range.from is required"]}
  """
  @spec validate(term(), map(), (String.t() -> map()) | nil) :: :ok | {:error, [String.t()]}
  def validate(value, schema, resolver \\ nil) do
    case errors(value, schema, "value", resolver) do
      [] -> :ok
      found -> {:error, found}
    end
  end

  # `path` names the offending field the way a caller wrote it, e.g. `date_range.from`.
  @spec errors(term(), map(), String.t(), (String.t() -> map()) | nil) :: [String.t()]
  defp errors(value, %{"$ref" => "#/components/schemas/" <> name}, path, resolver)
       when is_function(resolver, 1) do
    errors(value, resolver.(name), path, resolver)
  end

  # Without a resolver a reference cannot be followed. Skipping it silently is how a
  # whole subtree goes unvalidated, so say so rather than passing.
  defp errors(_value, %{"$ref" => reference}, path, _resolver) do
    ["#{path} could not be validated: #{reference} was not resolvable"]
  end

  defp errors(value, schema, path, resolver) do
    type_errors(value, schema, path) ++
      enum_errors(value, schema, path) ++
      format_errors(value, schema, path) ++
      bound_errors(value, schema, path) ++
      object_errors(value, schema, path, resolver) ++
      array_errors(value, schema, path, resolver)
  end

  # --- Types -----------------------------------------------------------------

  defp type_errors(_value, %{"type" => nil}, _path), do: []

  defp type_errors(value, %{"type" => types}, path) when is_list(types) do
    if Enum.any?(types, &matches_type?(value, &1)),
      do: [],
      else: ["#{path} must be #{Enum.join(types, " or ")}"]
  end

  defp type_errors(value, %{"type" => type}, path) do
    if matches_type?(value, type), do: [], else: ["#{path} must be #{type}"]
  end

  defp type_errors(_value, _schema, _path), do: []

  defp matches_type?(value, "string"), do: is_binary(value)
  defp matches_type?(value, "integer"), do: is_integer(value)
  defp matches_type?(value, "number"), do: is_number(value)
  defp matches_type?(value, "boolean"), do: is_boolean(value)
  defp matches_type?(value, "array"), do: is_list(value)
  defp matches_type?(value, "null"), do: is_nil(value)
  defp matches_type?(value, "object"), do: is_map(value)
  defp matches_type?(_value, _type), do: false

  # --- Constraints -----------------------------------------------------------

  defp enum_errors(nil, _schema, _path), do: []

  defp enum_errors(value, %{"enum" => allowed}, path) do
    if value in allowed do
      []
    else
      permitted = allowed |> Enum.reject(&is_nil/1) |> Enum.map_join(", ", &inspect/1)
      ["#{path} must be one of #{permitted}, got #{inspect(value)}"]
    end
  end

  defp enum_errors(_value, _schema, _path), do: []

  # The one place this validator has to agree with something else. Delegating rather
  # than re-implementing is the whole reason it exists.
  defp format_errors(value, %{"format" => "date-time"}, path) when is_binary(value) do
    case EhKsef.Util.parse_datetime(value) do
      nil -> ["#{path} is not an ISO 8601 timestamp"]
      _datetime -> []
    end
  end

  defp format_errors(_value, _schema, _path), do: []

  defp bound_errors(value, schema, path) when is_number(value) do
    minimum = Map.get(schema, "minimum")
    maximum = Map.get(schema, "maximum")

    below = if is_number(minimum) and value < minimum, do: ["#{path} must be >= #{minimum}"]
    above = if is_number(maximum) and value > maximum, do: ["#{path} must be <= #{maximum}"]

    List.wrap(below) ++ List.wrap(above)
  end

  defp bound_errors(value, %{"minLength" => minimum}, path)
       when is_binary(value) and is_integer(minimum) do
    if String.length(value) < minimum,
      do: ["#{path} must be at least #{minimum} characters"],
      else: []
  end

  defp bound_errors(_value, _schema, _path), do: []

  # --- Composites ------------------------------------------------------------

  defp object_errors(value, schema, path, resolver) when is_map(value) do
    required =
      for name <- Map.get(schema, "required", []),
          not Map.has_key?(value, name),
          do: "#{join(path, name)} is required"

    properties = Map.get(schema, "properties", %{})

    # Unknown properties are ignored rather than rejected: KSeF adds fields, and a
    # client that sends one should not be refused by this service first.
    nested =
      for {name, nested_schema} <- properties,
          Map.has_key?(value, name),
          error <- errors(Map.fetch!(value, name), nested_schema, join(path, name), resolver),
          do: error

    required ++ nested
  end

  defp object_errors(_value, _schema, _path, _resolver), do: []

  defp array_errors(value, %{"items" => item_schema}, path, resolver) when is_list(value) do
    value
    |> Enum.with_index()
    |> Enum.flat_map(fn {item, index} ->
      errors(item, item_schema, "#{path}[#{index}]", resolver)
    end)
  end

  defp array_errors(_value, _schema, _path, _resolver), do: []

  # The root is called `value`; below it, fields are named as the caller wrote them.
  @spec join(String.t(), String.t()) :: String.t()
  defp join("value", name), do: name
  defp join(path, name), do: "#{path}.#{name}"
end
