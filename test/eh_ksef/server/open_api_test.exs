defmodule EhKsef.Server.OpenAPITest do
  @moduledoc """
  Structural checks on the served OpenAPI document.

  The description is assembled by hand rather than derived from the router — `Plug.Router`
  offers no introspection — so these are what keep it honest. They need no Plug: the
  registry and schemas are pure data, and must stay loadable in a checkout without the
  optional `:plug` dependency.
  """

  use ExUnit.Case, async: true

  alias EhKsef.Server.OpenAPI
  alias EhKsef.Server.OpenAPI.{Registry, Schemas}

  doctest EhKsef.Server.OpenAPI
  doctest EhKsef.Server.OpenAPI.Registry
  doctest EhKsef.Server.OpenAPI.Schemas

  @router_source "lib/eh_ksef/server/router.ex"

  describe "drift against the router" do
    test "documents every route, and invents none" do
      # The old version of this asserted `subset?`, which caught an undocumented route
      # but let a documented-but-nonexistent one through. Equality catches both.
      routed =
        @router_source
        |> File.read!()
        |> then(&Regex.scan(~r/^\s*(?:get|post|put|delete)\s+"([^"]+)"/m, &1))
        |> Enum.map(fn [_all, route] -> route end)
        |> MapSet.new()

      documented = MapSet.new(OpenAPI.documented_routes())

      assert MapSet.size(routed) > 5, "no routes were found in #{@router_source}"

      assert MapSet.equal?(routed, documented), """
      undocumented routes: #{inspect(MapSet.difference(routed, documented))}
      documented but not routed: #{inspect(MapSet.difference(documented, routed))}
      """
    end

    test "every path template names its parameters exactly as the route does" do
      # `EhKsef.Server.Validate` looks a path parameter up in `conn.path_params` by the
      # name the document gives it. That only works while the two agree; if they ever
      # diverge the lookup finds nothing and silently skips validation, so this is the
      # check that keeps it honest rather than a cosmetic one.
      for operation <- Registry.operations() do
        route = String.split(operation.route, "/")
        path = String.split(operation.path, "/")

        assert length(route) == length(path),
               "#{operation.id}: #{operation.route} and #{operation.path} differ in shape"

        for {route_segment, path_segment} <- Enum.zip(route, path) do
          case route_segment do
            ":" <> name ->
              assert path_segment == "{#{name}}",
                     "#{operation.id}: route says #{route_segment}, document says #{path_segment}"

            static ->
              assert path_segment == static,
                     "#{operation.id}: route says #{static}, document says #{path_segment}"
          end
        end
      end
    end
  end

  describe "coexistence with the endpoint coverage report" do
    test "no documented route can be mistaken for a KSeF endpoint" do
      # `mix eh_ksef.check_endpoints` finds implemented KSeF endpoints by scanning
      # `lib/` for string literals starting with `/`. The service's own routes are in
      # `lib/` too, so if one ever collided with a KSeF path the coverage report would
      # silently overcount and the README would start lying.
      ksef_prefixes =
        "priv/openapi/ksef-v2.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("paths")
        |> Map.keys()
        |> Enum.map(&(&1 |> String.split("/", trim: true) |> hd()))
        |> MapSet.new()

      for route <- EhKsef.Server.OpenAPI.documented_routes() do
        prefix = route |> String.split("/", trim: true) |> hd()

        refute MapSet.member?(ksef_prefixes, prefix),
               "#{route} shares its first segment with a KSeF endpoint"
      end
    end
  end

  describe "operations" do
    test "each has a unique id" do
      ids = Enum.map(Registry.operations(), & &1.id)
      assert ids == Enum.uniq(ids)
    end

    test "each declares a success response with a schema" do
      # This is the property that makes the document worth generating from.
      for operation <- Registry.operations() do
        assert map_size(operation.responses) > 0, "#{operation.id} declares no response"

        for {status, response} <- operation.responses do
          assert status in 200..299
          assert response.media_type =~ "/"
          assert is_map(response.schema) or match?({:ref, _name}, response.schema)
        end
      end
    end

    test "every authenticated operation documents the ways authentication fails" do
      for operation <- Registry.operations(), not operation.public? do
        assert :unauthorized in operation.errors, "#{operation.id} omits 401"
        assert :misconfigured in operation.errors, "#{operation.id} omits 500"
        assert :session_unavailable in operation.errors, "#{operation.id} omits 503"
      end
    end

    test "public operations are exactly the ones the router leaves unauthenticated" do
      # Read from the router's own `@public_paths` rather than repeated here: a copy
      # would drift, and documenting an authenticated route as open is exactly the
      # mistake worth catching.
      [_all, list] =
        Regex.run(~r/@public_paths\s+\[([^\]]+)\]/, File.read!(@router_source))

      exempt =
        Regex.scan(~r/"([^"]+)"/, list) |> Enum.map(fn [_all, path] -> path end) |> Enum.sort()

      public =
        Registry.operations() |> Enum.filter(& &1.public?) |> Enum.map(& &1.route) |> Enum.sort()

      assert public == exempt
    end

    test "every path parameter is declared, and marked required" do
      for operation <- Registry.operations() do
        in_path =
          Regex.scan(~r/\{(\w+)\}/, operation.path) |> Enum.map(fn [_all, name] -> name end)

        declared =
          operation.parameters |> Enum.filter(&(&1.in == :path)) |> Enum.map(& &1.name)

        assert Enum.sort(in_path) == Enum.sort(declared),
               "#{operation.id}: #{operation.path} declares #{inspect(declared)}"

        for parameter <- operation.parameters, parameter.in == :path do
          assert parameter.required?, "#{operation.id}: #{parameter.name} must be required"
        end
      end
    end
  end

  describe "schemas" do
    test "every reference resolves" do
      for {name, _schema} <- Schemas.all(), reference <- references(Schemas.fetch!(name)) do
        assert Map.has_key?(Schemas.all(), reference),
               "#{name} references #{reference}, which does not exist"
      end

      for operation <- Registry.operations() do
        for {:ref, name} <- schema_refs(operation) do
          assert Map.has_key?(Schemas.all(), name),
                 "#{operation.id} references #{name}, which does not exist"
        end
      end
    end

    test "none is dead" do
      # A schema nothing points at is either a mistake or a leftover.
      reachable =
        Enum.flat_map(Registry.operations(), fn operation ->
          Enum.map(schema_refs(operation), fn {:ref, name} -> name end)
        end)

      nested = Enum.flat_map(Map.keys(Schemas.all()), &references(Schemas.fetch!(&1)))
      reachable = MapSet.new(reachable ++ nested ++ ["Problem"])

      unreferenced = MapSet.difference(MapSet.new(Map.keys(Schemas.all())), reachable)

      assert MapSet.size(unreferenced) == 0, "unreferenced schemas: #{inspect(unreferenced)}"
    end
  end

  describe "the validator understands every schema" do
    test "no schema uses a keyword the validator would silently ignore" do
      # This is what makes hand-rolling `EhKsef.Server.Schema` defensible. A constraint
      # it does not implement would otherwise be documented and never enforced.
      supported = MapSet.new(EhKsef.Server.Schema.supported_keywords())

      used =
        Schemas.all()
        |> Map.values()
        |> Enum.flat_map(&keywords/1)
        |> MapSet.new()

      unsupported = MapSet.difference(used, supported)

      assert MapSet.size(unsupported) == 0, """
      these keywords appear in the schemas but the validator ignores them:       #{inspect(MapSet.to_list(unsupported))}
      Either implement them in EhKsef.Server.Schema, or stop using them.
      """
    end

    test "the parameter schemas are covered too" do
      supported = MapSet.new(EhKsef.Server.Schema.supported_keywords())

      used =
        Registry.operations()
        |> Enum.flat_map(& &1.parameters)
        |> Enum.flat_map(&keywords(&1.schema))
        |> MapSet.new()

      assert MapSet.subset?(used, supported),
             "unsupported: #{inspect(MapSet.difference(used, supported))}"
    end
  end

  describe "spec/0" do
    test "round-trips through JSON" do
      # Catches an atom key or a struct that leaked into a schema — neither survives
      # encoding, and both would only fail once a client asked for the document.
      spec = OpenAPI.spec()

      assert spec |> Jason.encode!() |> Jason.decode!() == encodable(spec)
    end

    test "names concrete error statuses rather than 4XX and 5XX" do
      responses = get_in(OpenAPI.spec(), ["paths", "/v1/invoices/query", "post", "responses"])

      refute Map.has_key?(responses, "4XX")
      assert Map.has_key?(responses, "400")
      assert Map.has_key?(responses, "401")
      assert Map.has_key?(responses, "503")
    end

    test "every error response resolves to a Problem document" do
      spec = OpenAPI.spec()

      for {_path, methods} <- spec["paths"],
          {_method, operation} <- methods,
          {status, response} <- operation["responses"],
          String.to_integer(status) >= 400 do
        assert %{"$ref" => "#/components/responses/" <> kind} = response
        assert Map.has_key?(spec["components"]["responses"], kind)

        assert get_in(spec, [
                 "components",
                 "responses",
                 kind,
                 "content",
                 "application/problem+json",
                 "schema"
               ]) == %{"$ref" => "#/components/schemas/Problem"}
      end
    end

    test "marks the public operations as needing no security" do
      spec = OpenAPI.spec()

      assert spec["paths"]["/healthz"]["get"]["security"] == []
      refute Map.has_key?(spec["paths"]["/v1/status"]["get"], "security")
    end
  end

  # --- Helpers ---------------------------------------------------------------

  # Every JSON Schema keyword used anywhere in a schema tree. Property *names* are not
  # keywords, so `properties` and `items` recurse but their keys are not collected.
  defp keywords(%{} = schema) do
    own = Map.keys(schema)

    nested =
      Enum.flat_map(schema, fn
        {"properties", properties} -> properties |> Map.values() |> Enum.flat_map(&keywords/1)
        {"items", items} -> keywords(items)
        {"oneOf", branches} -> Enum.flat_map(branches, &keywords/1)
        {_other, _value} -> []
      end)

    own ++ nested
  end

  defp keywords(_scalar), do: []

  defp references(%{"$ref" => "#/components/schemas/" <> name}), do: [name]

  defp references(%{} = map), do: map |> Map.values() |> Enum.flat_map(&references/1)

  defp references(list) when is_list(list), do: Enum.flat_map(list, &references/1)

  defp references(_scalar), do: []

  defp schema_refs(operation) do
    bodies =
      case operation.request_body do
        nil -> []
        body -> [body.schema]
      end

    (bodies ++ Enum.map(Map.values(operation.responses), & &1.schema))
    |> Enum.filter(&match?({:ref, _name}, &1))
  end

  # `Jason` turns atom keys and values into strings; comparing against this is what
  # makes the round-trip assertion meaningful rather than trivially true.
  defp encodable(%{} = map) do
    Map.new(map, fn {key, value} -> {to_string(key), encodable(value)} end)
  end

  defp encodable(list) when is_list(list), do: Enum.map(list, &encodable/1)

  defp encodable(atom) when is_atom(atom) and not is_nil(atom) and not is_boolean(atom),
    do: to_string(atom)

  defp encodable(other), do: other
end
