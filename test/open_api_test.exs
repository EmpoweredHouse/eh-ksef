defmodule EhKsef.OpenAPITest do
  @moduledoc """
  Checks on the generated KSeF endpoint table.

  The table is generated, so these do not test the data so much as the properties the
  rest of the library relies on: that the documentation links it derives are the same
  ones written by hand, and that its presence in `lib/` has not quietly broken the
  endpoint coverage report.
  """

  use ExUnit.Case, async: true

  doctest EhKsef.OpenAPI

  describe "the table" do
    test "covers every path in the bundled description" do
      spec_paths =
        "priv/openapi/ksef-v2.json"
        |> File.read!()
        |> Jason.decode!()
        |> Map.fetch!("paths")
        |> Map.keys()
        |> MapSet.new()

      table_paths = EhKsef.OpenAPI.operations() |> Enum.map(& &1.path) |> MapSet.new()

      assert MapSet.equal?(spec_paths, table_paths)
    end

    test "every operation has a summary and a documentation link" do
      for operation <- EhKsef.OpenAPI.operations() do
        assert operation.summary != "", "#{operation.method} #{operation.path} has no summary"
        assert operation.docs_url =~ "api.ksef.mf.gov.pl"
        assert operation.tag != ""
      end
    end

    test "every operation carries the request limits KSeF publishes" do
      # These are the input `EhKsef.RateLimiter` needs to pace itself against KSeF
      # without discovering the limits by being throttled.
      for operation <- EhKsef.OpenAPI.operations() do
        assert %{group: group, per_second: per_second} = operation.rate_limit,
               "#{operation.method} #{operation.path} has no rate limit"

        # KSeF writes "-" where it publishes no value; that becomes nil, never the
        # literal dash.
        assert is_nil(group) or (is_binary(group) and group != "-")
        assert is_integer(per_second) and per_second > 0
      end
    end

    test "only the authentication endpoints are left without a bucket" do
      # A group of nil means KSeF publishes a cap but no shared bucket. If this set ever
      # grows, a limiter keyed on groups is silently not pacing those calls.
      ungrouped =
        EhKsef.OpenAPI.operations()
        |> Enum.filter(&is_nil(&1.rate_limit.group))
        |> Enum.map(& &1.path)
        |> Enum.sort()

      assert ungrouped == [
               "/auth/challenge",
               "/auth/ksef-token",
               "/auth/token/redeem",
               "/auth/token/refresh",
               "/auth/xades-signature",
               "/auth/{referenceNumber}",
               "/peppol/query",
               "/security/public-key-certificates"
             ]
    end

    test "the groups match the taxonomy GET /rate-limits reports" do
      # If these drift, a limiter built from this table and one refreshed from the live
      # endpoint would be counting against different buckets.
      live_groups =
        "priv/openapi/ksef-v2.json"
        |> File.read!()
        |> Jason.decode!()
        |> get_in(["components", "schemas", "EffectiveApiRateLimits", "properties"])
        |> Map.keys()
        |> MapSet.new()

      table_groups =
        EhKsef.OpenAPI.operations()
        |> Enum.map(& &1.rate_limit.group)
        |> Enum.reject(&is_nil/1)
        |> MapSet.new()

      assert MapSet.subset?(table_groups, live_groups),
             "groups not in EffectiveApiRateLimits: " <>
               inspect(MapSet.difference(table_groups, live_groups))
    end
  end

  describe "documentation links" do
    test "every link written by hand is one the table also derives" do
      # The 20-odd `[docs](...)` links in `lib/` were typed by hand. This is what stops
      # them rotting after a KSeF revision moves an operation to another tag.
      derived = EhKsef.OpenAPI.operations() |> Enum.map(& &1.docs_url) |> MapSet.new()

      for {file, link} <- handwritten_links(), String.contains?(link, "/paths/") do
        assert MapSet.member?(derived, link),
               "#{file} links to an operation the table does not derive:\n  #{link}"
      end
    end

    test "there are links to check, so this suite cannot pass by finding nothing" do
      operation_links =
        handwritten_links() |> Enum.filter(fn {_f, l} -> String.contains?(l, "/paths/") end)

      assert length(operation_links) >= 15
    end

    test "tag-only links name a tag the description actually has" do
      tags = EhKsef.OpenAPI.operations() |> Enum.map(& &1.tag) |> MapSet.new()

      slugs =
        MapSet.new(tags, fn tag ->
          tag
          |> String.replace("ł", "l")
          |> String.replace("Ł", "L")
          |> String.normalize(:nfd)
          |> String.replace(~r/[\x{0300}-\x{036f}]/u, "")
          |> String.replace(" ", "-")
        end)

      for {file, link} <- handwritten_links(), not String.contains?(link, "/paths/") do
        slug = link |> String.split("#tag/") |> List.last()

        assert MapSet.member?(slugs, slug), "#{file} links to unknown tag #{inspect(slug)}"
      end
    end
  end

  describe "coexistence with the endpoint coverage report" do
    test "the generated table is excluded from the implemented-endpoint scan" do
      # `mix eh_ksef.check_endpoints` finds implemented endpoints by scanning `lib/` for
      # path literals. This file lists all 59, so without the exclusion the report reads
      # 59/59 and the README's coverage claim becomes a lie.
      source = File.read!("lib/mix/tasks/eh_ksef.check_endpoints.ex")

      assert source =~ "lib/eh_ksef/open_api.ex"
      assert source =~ "@excluded_paths"
      assert source =~ "Enum.reject(&String.starts_with?(&1, @excluded_paths))"
    end
  end

  # Links wrap across lines inside `@doc` strings, so newline-plus-indent runs inside a
  # URL have to be rejoined before matching.
  defp handwritten_links do
    for file <- Path.wildcard("lib/**/*.ex"),
        flat = file |> File.read!() |> rejoin_wrapped_urls(),
        [link] <-
          Regex.scan(
            ~r{https://api\.ksef\.mf\.gov\.pl/docs/v2/index\.html#[^\s)\]"]+},
            flat,
            capture: :first
          ) do
      {file, link}
    end
  end

  defp rejoin_wrapped_urls(source) do
    source
    |> String.replace(~r/\n\s*/, " ")
    |> String.replace(~r{(index\.html#[^\s)]*)\s+([~%\w])}, "\\1\\2")
  end
end
