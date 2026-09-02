if Code.ensure_loaded?(Plug.Conn) do
  defmodule EhKsef.Server.Docs do
    @moduledoc """
    Serves the OpenAPI description as a browsable reference page at `GET /docs`.

    ## Why the renderer is vendored

    The usual way to do this is a `<script>` tag pointing at a CDN. This service holds a
    live KSeF session and is meant to run on a private network — often one with no
    outbound access at all — so the renderer is shipped in `priv/docs` and served from
    this host. Nothing the page loads leaves the deployment, and the page's
    `content-security-policy` can therefore be `'self'` rather than naming a third party.

    The cost is about a megabyte in the package. `EhKsef.Server.Docs.available?/0` says
    whether the asset is actually present, so a build that strips it degrades to a clear
    404 rather than a blank page.

    ## Why it is off by default

    The page is unauthenticated — a browser navigating to it cannot send a bearer token
    — and it advertises every route the service has. That is the same reasoning that
    already makes `/openapi.json` public, but serving a full UI is a bigger step, so it
    is opt-in:

        config :eh_ksef, EhKsef.Server, docs: true

    Both supported ways of starting the service build their options from the
    environment and replace that configuration wholesale, so from `mix eh_ksef.server`
    or a release the switch is the variable rather than the config file:

        KSEF_SERVER_DOCS=true mix eh_ksef.server
    """

    @asset_path "docs/redoc.standalone.js"

    # `'self'` throughout: the page loads nothing from anywhere else. `unsafe-inline`
    # covers the bootstrap script and Redoc's own injected styles.
    @csp "default-src 'none'; script-src 'self' 'unsafe-inline'; " <>
           "style-src 'self' 'unsafe-inline'; font-src 'self' data:; " <>
           "img-src 'self' data:; connect-src 'self'"

    @doc """
    Renders the reference page, or a 404 Problem when docs are disabled.

    ## Examples

        get "/docs" do
          EhKsef.Server.Docs.render(conn)
        end
    """
    @spec render(Plug.Conn.t()) :: Plug.Conn.t()
    def render(conn) do
      conn
      |> Plug.Conn.put_resp_content_type("text/html")
      |> Plug.Conn.put_resp_header("content-security-policy", @csp)
      |> Plug.Conn.send_resp(200, page())
    end

    @doc """
    Serves the vendored renderer.

    ## Examples

        get "/docs/redoc.standalone.js" do
          EhKsef.Server.Docs.render_asset(conn)
        end
    """
    @spec render_asset(Plug.Conn.t()) :: Plug.Conn.t()
    def render_asset(conn) do
      conn
      |> Plug.Conn.put_resp_content_type("application/javascript")
      # The bundle is pinned to a release, so it can be cached hard.
      |> Plug.Conn.put_resp_header("cache-control", "public, max-age=86400, immutable")
      |> Plug.Conn.send_file(200, asset_file())
    end

    @doc """
    Whether the vendored renderer is present in this build.

    ## Examples

        iex> is_boolean(EhKsef.Server.Docs.available?())
        true
    """
    @spec available?() :: boolean()
    def available?, do: File.regular?(asset_file())

    @doc """
    Whether `GET /docs` is enabled for this deployment.

    Requires both the configuration flag and the vendored asset, so a stripped build
    cannot advertise a page it can't render.

    ## Examples

        iex> is_boolean(EhKsef.Server.Docs.enabled?())
        true
    """
    @spec enabled?() :: boolean()
    def enabled? do
      configured? =
        :eh_ksef
        |> Application.get_env(EhKsef.Server, [])
        |> Keyword.get(:docs, false)

      configured? == true and available?()
    end

    @spec asset_file() :: Path.t()
    defp asset_file, do: Application.app_dir(:eh_ksef, Path.join("priv", @asset_path))

    # Redoc reads the description from `spec-url`, so the page itself stays tiny and the
    # document is fetched from the route that already serves it.
    @spec page() :: String.t()
    defp page do
      """
      <!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1" />
          <title>KSeF headless service &mdash; API reference</title>
          <style>body { margin: 0; padding: 0; }</style>
        </head>
        <body>
          <redoc spec-url="/openapi.json"></redoc>
          <script src="/docs/redoc.standalone.js"></script>
        </body>
      </html>
      """
    end
  end
end
