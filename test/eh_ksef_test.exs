defmodule EhKsefTest do
  use ExUnit.Case, async: true

  doctest EhKsef
  doctest EhKsef.Config
  doctest EhKsef.Config.Schema
  doctest EhKsef.Limits
  doctest EhKsef.Types
  doctest EhKsef.Telemetry
end
