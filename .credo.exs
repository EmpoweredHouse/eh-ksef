# Credo configuration for the ksef library.
#
# `extra` merges with Credo's default check set rather than replacing it, so the
# full strict suite still runs; only the handful of checks below are adjusted.
%{
  configs: [
    %{
      name: "default",
      files: %{
        included: ["lib/", "test/", "mix.exs", ".credo.exs"],
        excluded: [~r"/_build/", ~r"/deps/", ~r"/priv/"]
      },
      strict: true,
      parse_timeout: 5000,
      color: true,
      checks: %{
        extra: [
          # Doc-heavy modules legitimately run past the default; the formatter
          # already holds code to 98 columns.
          {Credo.Check.Readability.MaxLineLength, [max_length: 120]},
          # Long, well-named pattern-matched clause heads are the idiom here.
          {Credo.Check.Refactor.CyclomaticComplexity, [max_complexity: 12]},
          # Two-segment module names such as `Req.Test` and `Plug.Conn` read
          # better fully qualified than aliased to a bare `Test` or `Conn`.
          {Credo.Check.Design.AliasUsage, [if_nested_deeper_than: 3]}
        ],
        disabled: [
          # "KSeF" is a proper noun with irregular casing; this check would
          # insist on `Ksef`, which is not how the system is spelled.
          {Credo.Check.Readability.ModuleNames, []},
          # Tags are tracked as issues rather than failing the build.
          {Credo.Check.Design.TagTODO, []},
          {Credo.Check.Design.TagFIXME, []}
        ]
      }
    }
  ]
}
