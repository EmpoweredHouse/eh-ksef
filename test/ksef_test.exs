defmodule KSeFTest do
  use ExUnit.Case, async: true

  doctest KSeF
  doctest KSeF.Config
  doctest KSeF.Config.Schema
  doctest KSeF.Limits
  doctest KSeF.Types
  doctest KSeF.Telemetry
end
