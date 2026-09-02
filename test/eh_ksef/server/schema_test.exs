defmodule EhKsef.Server.SchemaTest do
  use ExUnit.Case, async: true

  alias EhKsef.Server.Schema

  describe "types" do
    test "accepts each JSON type" do
      for {value, type} <- [
            {"text", "string"},
            {1, "integer"},
            {1.5, "number"},
            {true, "boolean"},
            {[], "array"},
            {%{}, "object"},
            {nil, "null"}
          ] do
        assert Schema.validate(value, %{"type" => type}) == :ok
      end
    end

    test "rejects a mismatch, naming the expected type" do
      assert {:error, ["value must be integer"]} = Schema.validate("1", %{"type" => "integer"})
      assert {:error, ["value must be string"]} = Schema.validate(1, %{"type" => "string"})
    end

    test "an integer is not a float, and a float is not an integer" do
      assert Schema.validate(1, %{"type" => "number"}) == :ok
      assert {:error, _errors} = Schema.validate(1.5, %{"type" => "integer"})
    end

    test "a union accepts any member and names them all when it fails" do
      schema = %{"type" => ["integer", "string"]}

      assert Schema.validate(7, schema) == :ok
      assert Schema.validate("7", schema) == :ok
      assert {:error, ["value must be integer or string"]} = Schema.validate(true, schema)
    end

    test "a nullable type accepts nil" do
      assert Schema.validate(nil, %{"type" => ["string", "null"]}) == :ok
    end

    test "an unknown type matches nothing rather than everything" do
      assert {:error, _errors} = Schema.validate("x", %{"type" => "sometype"})
    end
  end

  describe "enum" do
    test "accepts a member and rejects a non-member" do
      schema = %{"type" => "string", "enum" => ["Issue", "PermanentStorage"]}

      assert Schema.validate("Issue", schema) == :ok
      assert {:error, [error]} = Schema.validate("Whenever", schema)
      assert error =~ ~s("Issue", "PermanentStorage")
      assert error =~ ~s(got "Whenever")
    end

    test "does not fire on an absent value" do
      # A nullable enum is how an optional field is spelled; nil must not be reported
      # as an illegal member.
      assert Schema.validate(nil, %{"enum" => ["a", "b"]}) == :ok
    end

    test "omits nil from the listed values, which would only confuse" do
      assert {:error, [error]} = Schema.validate("x", %{"enum" => ["online", "offline", nil]})
      refute error =~ "nil"
    end
  end

  describe "format: date-time" do
    test "agrees with the parser the rest of the service uses" do
      # The reason this validator is hand-rolled. If these two ever disagree, a request
      # is accepted here and rejected downstream, or the reverse.
      schema = %{"type" => "string", "format" => "date-time"}

      for value <- ["2026-08-01T00:00:00Z", "2026-08-01T10:30:00+02:00"] do
        assert Schema.validate(value, schema) == :ok
        assert EhKsef.Util.parse_datetime(value)
      end

      for value <- ["last Tuesday", "2026-13-45T99:99:99Z", ""] do
        assert {:error, _errors} = Schema.validate(value, schema)
        refute EhKsef.Util.parse_datetime(value)
      end
    end

    test "is not applied to a non-string" do
      assert Schema.validate(nil, %{"format" => "date-time"}) == :ok
    end
  end

  describe "bounds" do
    test "enforces minimum and maximum" do
      schema = %{"type" => "integer", "minimum" => 1, "maximum" => 10}

      assert Schema.validate(5, schema) == :ok
      assert {:error, ["value must be >= 1"]} = Schema.validate(0, schema)
      assert {:error, ["value must be <= 10"]} = Schema.validate(11, schema)
    end

    test "enforces minLength on strings" do
      schema = %{"type" => "string", "minLength" => 3}

      assert Schema.validate("abc", schema) == :ok
      assert {:error, [error]} = Schema.validate("ab", schema)
      assert error =~ "at least 3 characters"
    end
  end

  describe "objects" do
    test "reports every missing required field, by path" do
      schema = %{"type" => "object", "required" => ["a", "b", "c"]}

      assert {:error, errors} = Schema.validate(%{"a" => 1}, schema)
      assert errors == ["b is required", "c is required"]
    end

    test "names nested fields with a dotted path" do
      schema = %{
        "type" => "object",
        "properties" => %{
          "dateRange" => %{"type" => "object", "required" => ["from"]}
        }
      }

      assert {:error, ["dateRange.from is required"]} =
               Schema.validate(%{"dateRange" => %{}}, schema)
    end

    test "ignores unknown properties, because KSeF adds fields" do
      schema = %{"type" => "object", "properties" => %{"a" => %{"type" => "integer"}}}

      assert Schema.validate(%{"a" => 1, "unexpected" => "value"}, schema) == :ok
    end

    test "collects problems from several fields at once" do
      schema = %{
        "type" => "object",
        "required" => ["a"],
        "properties" => %{"b" => %{"type" => "integer"}}
      }

      assert {:error, errors} = Schema.validate(%{"b" => "not an integer"}, schema)
      assert length(errors) == 2
    end
  end

  describe "arrays" do
    test "validates each item and reports its index" do
      schema = %{"type" => "array", "items" => %{"type" => "string"}}

      assert Schema.validate(["a", "b"], schema) == :ok
      assert {:error, ["value[1] must be string"]} = Schema.validate(["a", 2], schema)
    end

    test "validates items nested in an object, by path" do
      schema = %{
        "type" => "object",
        "properties" => %{
          "currencyCodes" => %{"type" => "array", "items" => %{"type" => "string"}}
        }
      }

      assert {:error, ["currencyCodes[0] must be string"]} =
               Schema.validate(%{"currencyCodes" => [1]}, schema)
    end
  end

  describe "$ref" do
    test "is followed when a resolver is given" do
      schema = %{"$ref" => "#/components/schemas/Range"}
      resolver = fn "Range" -> %{"type" => "object", "required" => ["from"]} end

      assert Schema.validate(%{"from" => "x"}, schema, resolver) == :ok
      assert {:error, ["from is required"]} = Schema.validate(%{}, schema, resolver)
    end

    test "is followed through nesting" do
      schema = %{
        "type" => "object",
        "properties" => %{"range" => %{"$ref" => "#/components/schemas/Range"}}
      }

      resolver = fn "Range" ->
        %{"type" => "object", "properties" => %{"from" => %{"format" => "date-time"}}}
      end

      assert {:error, ["range.from is not an ISO 8601 timestamp"]} =
               Schema.validate(%{"range" => %{"from" => "nope"}}, schema, resolver)
    end

    test "reports rather than silently passing when it cannot be resolved" do
      # Skipping an unresolvable reference is how a whole subtree goes unvalidated
      # without anyone noticing.
      assert {:error, [error]} = Schema.validate(%{}, %{"$ref" => "#/components/schemas/Gone"})
      assert error =~ "not resolvable"
    end
  end

  describe "supported_keywords/0" do
    test "lists what the validator actually implements" do
      for keyword <- ~w(type properties required items enum format minimum maximum minLength) do
        assert keyword in Schema.supported_keywords()
      end
    end
  end
end
