import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.main import same_origin


def _request(origin: str, host: str = "umbrel.local", fetch_site: str | None = None,
             forwarded_host: str | None = None, forwarded_proto: str | None = None) -> Request:
    headers = [(b"origin", origin.encode()), (b"host", host.encode())]
    if fetch_site:
        headers.append((b"sec-fetch-site", fetch_site.encode()))
    if forwarded_host:
        headers.append((b"x-forwarded-host", forwarded_host.encode()))
    if forwarded_proto:
        headers.append((b"x-forwarded-proto", forwarded_proto.encode()))
    return Request({
        "type": "http",
        "method": "POST",
        "path": "/api/wallet/scan",
        "query_string": b"",
        "headers": headers,
        "scheme": "http",
        "server": (host, 80),
        "client": ("127.0.0.1", 12345),
    })


def test_same_origin_request_allowed():
    same_origin(_request("http://umbrel.local"))


def test_cross_origin_request_rejected():
    with pytest.raises(HTTPException) as exc:
        same_origin(_request("https://attacker.example", fetch_site="cross-site"))
    assert exc.value.status_code == 403


def test_same_origin_public_host_with_port_is_allowed_even_when_fetch_site_says_same_site():
    # Fetch Metadata's "same-site" is broader than same-origin. A matching
    # Origin+Host pair is decisive and must not be rejected by that metadata.
    same_origin(_request(
        "http://192.168.1.208:8080",
        host="192.168.1.208:8080",
        fetch_site="same-site",
    ))


def test_same_origin_default_port_matches_explicit_host_port():
    same_origin(_request("http://umbrel.local", host="umbrel.local:80", fetch_site="same-origin"))


def test_same_site_with_mismatched_origin_is_rejected():
    with pytest.raises(HTTPException) as exc:
        same_origin(_request(
            "http://attacker.example",
            host="192.168.1.208:8080",
            fetch_site="same-site",
        ))
    assert exc.value.status_code == 403


def test_same_origin_browser_request_survives_umbrel_internal_host_rewrite():
    # The browser sees the public Umbrel URL, while the app container can see
    # the internal app-proxy host. Fetch Metadata proves the browser classified
    # the POST as same-origin without weakening cross-site rejection.
    same_origin(_request(
        "http://192.168.1.208",
        host="10.21.21.72:8080",
        fetch_site="same-origin",
    ))


def test_same_origin_rejects_missing_origin_and_cross_site_metadata():
    with pytest.raises(HTTPException):
        same_origin(_request("", host="umbrel.local", fetch_site="same-origin"))
    with pytest.raises(HTTPException):
        same_origin(_request("http://umbrel.local", fetch_site="cross-site"))


def test_wallet_and_signer_navigation_has_native_fallbacks():
    from pathlib import Path

    static = Path(__file__).resolve().parents[1] / "app" / "static"
    html = (static / "index.html").read_text()
    assert 'href="/wallet#watch"' in html
    assert 'href="/wallet#signer"' in html
    assert 'href="/"' in html
    assert 'href="/wallet#datum"' in html
    assert '<iframe title="Knettermans Datum" src="/datum/open"' in html
    app_js = (static / "app.js").read_text()
    assert 'activateFromLocation' in app_js
    assert 'window.addEventListener("hashchange",activateFromLocation)' in app_js
    assert "history.pushState" not in app_js
    assert "/knatum-api/wallet/scan" in app_js




def test_security_copy_watch_only_icon_and_scroll_to_top_behavior():
    from pathlib import Path

    static = Path(__file__).resolve().parents[1] / "app" / "static"
    html = (static / "index.html").read_text()
    script = (static / "app.js").read_text()
    icon = (static / "logos" / "watch-only.svg").read_text()

    assert "Wallet scanning uses Knatum’s own Knots RPC. Full spent-transaction history is not always complete" in html
    assert "Full spent-transaction history is not included" not in html
    assert html.count("/knatum-assets/logos/watch-only.svg") == 2
    assert "viewBox=\"0 0 256 256\"" in icon
    assert "scrollRestoration=\"manual\"" in script
    assert "window.scrollTo({top:0,left:0,behavior:\"instant\"})" in script
    assert "requestAnimationFrame(()=>requestAnimationFrame(reset))" in script
    assert "document.documentElement.scrollTop=0" in script and "document.body.scrollTop=0" in script
    assert 'window.addEventListener("pageshow",scrollWorkspaceToTop)' in script
    assert 'datumFrame.addEventListener("load",resetDatumFrame)' in script
    assert 'datumFrame.contentDocument?.readyState==="complete"' in script
    assert 'window.addEventListener("popstate",activateFromLocation)' in script

def test_root_proxy_does_not_inject_runtime_navigation(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    upstream_html = (
        "<!doctype html><html><head><title>Knots</title></head>"
        "<body><div id='app'>Original Knots dashboard</div></body></html>"
    )

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, url, **kwargs):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                content=upstream_html,
                request=httpx.Request(method, url),
            )

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        response = client.get("/")
        assert response.status_code == 200
        # Preserve the upstream dashboard markup while replacing only its favicon.
        assert "Original Knots dashboard" in response.text
        assert "<title>Knots</title>" in response.text
        assert "/knatum-assets/logos/knots-favicon.svg?v=0.1.29" in response.text
        assert "bottom-nav.js" not in response.text
        assert "x-knatum-bottom-navigation" not in response.headers
        for logo in ("datum.jpg", "watch-only.webp", "watch-only.svg", "offline-signer.webp"):
            asset = client.get(f"/knatum-assets/logos/{logo}")
            assert asset.status_code == 200
            assert len(asset.content) > 100



def test_wallet_workspace_has_no_overview_page_or_link():
    from pathlib import Path

    static = Path(__file__).resolve().parents[1] / "app" / "static"
    html = (static / "index.html").read_text()
    assert 'id="overview"' not in html
    assert 'data-tab="overview"' not in html
    assert 'href="/wallet#watch"' in html
    assert 'href="/wallet#signer"' in html


def test_datum_proxy_preserves_original_dashboard_markup(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    requested = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, url, **kwargs):
            requested.append(url)
            if url.endswith("/"):
                body = (
                    '<!doctype html><html><head><title>DATUM</title></head>'
                    '<body><a href="/">Status</a><a href="/config">Config</a>'
                    '<script src="/assets/app.js"></script></body></html>'
                )
                return httpx.Response(200, headers={"content-type": "text/html"}, content=body,
                                      request=httpx.Request(method, url))
            if url.endswith("/assets/app.js"):
                body = 'fetch("/api/config"); window.location.href="/config";'
                return httpx.Response(200, headers={"content-type": "application/javascript"},
                                      content=body, request=httpx.Request(method, url))
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  content="<main>DATUM CONFIG PAGE</main>",
                                  request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        home = client.get("/datum/")
        assert home.status_code == 200
        assert 'id="knatum-return-nav"' not in home.text
        assert 'href="/datum/">Status</a>' in home.text
        assert 'href="/config"' in home.text
        assert 'src="/datum/assets/app.js"' in home.text

        script = client.get("/datum/assets/app.js")
        assert script.status_code == 200
        assert 'fetch("/datum/api/config")' in script.text
        assert 'window.location.href="/config"' in script.text

        config = client.get("/config")
        assert config.status_code == 200
        assert "DATUM CONFIG PAGE" in config.text
        assert requested == [
            main.DATUM_DASHBOARD_URL + "/",
            main.DATUM_DASHBOARD_URL + "/assets/app.js",
            main.DATUM_DASHBOARD_URL + "/config",
        ]



def test_datum_admin_pages_keep_layout_assets_and_status_navigation(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    requested = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            requested.append(url)
            body = (
                '<!doctype html><html><head><title>DATUM admin</title>'
                '<link rel="stylesheet" href="assets/admin.css"></head><body>'
                '<a href="/">Status</a><a href="/config">Config</a>'
                '<script src="assets/admin.js"></script><main>DATUM admin page</main>'
                '</body></html>'
            )
            return httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"},
                                  content=body, request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        for path in ("/config", "/clients", "/threads"):
            response = client.get(path)
            assert response.status_code == 200
            assert 'href="/datum/assets/admin.css"' in response.text
            assert 'src="/datum/assets/admin.js"' in response.text
            assert 'href="/datum/">Status</a>' in response.text
            assert 'href="/config">Config</a>' in response.text

    assert requested == [
        main.DATUM_DASHBOARD_URL + "/config",
        main.DATUM_DASHBOARD_URL + "/clients",
        main.DATUM_DASHBOARD_URL + "/threads",
    ]


def test_knatum_shows_datum_credentials_and_keeps_app_password_configured():
    from pathlib import Path

    manifest = (Path(__file__).resolve().parents[2] / "knettermans-knatum" / "umbrel-app.yml").read_text()
    assert 'defaultUsername: "admin"' in manifest
    assert 'deterministicPassword: true' in manifest

    import yaml
    compose = yaml.safe_load((Path(__file__).resolve().parents[2] / "knettermans-knatum" / "docker-compose.yml").read_text())
    assert compose["services"]["web"]["environment"]["DATUM_ADMIN_PASSWORD"] == "${APP_PASSWORD}"
    assert compose["services"]["web"]["environment"]["DATUM_CONFIG_FILE"] == "/run/datum/datum_gateway_config.json"
    assert "${APP_DATA_DIR}/data/datum/settings/:/run/datum:ro" in compose["services"]["web"]["volumes"]

    hook = (Path(__file__).resolve().parents[2] / "knettermans-knatum" / "hooks" / "pre-start").read_text()
    assert '--arg admin "${APP_PASSWORD}"' in hook
    assert 'APP_PASSWORD:-umbrel' not in hook
    assert '| if .api.admin_password == "umbrel" then .api.admin_password=$admin else . end' in hook
    assert 'if .api.admin_password == "umbrel"' in hook


def test_datum_authentication_is_requested_only_when_config_is_opened(monkeypatch, tmp_path):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    requested = []
    forwarded_authorization = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            requested.append(url)
            auth = kwargs.get("headers", {}).get("authorization", "")
            if url.endswith("/config"):
                forwarded_authorization.append(auth)
                if 'uri="/config"' not in auth:
                    return httpx.Response(401, headers={"WWW-Authenticate": 'Digest realm="DATUM Gateway", nonce="test", qop="auth", algorithm=SHA-256'},
                                          content="Configuration requires admin access.",
                                          request=httpx.Request(method, url))
                return httpx.Response(200, headers={"content-type":"text/html"},
                                      content="<main>DATUM CONFIG PAGE</main>",
                                      request=httpx.Request(method, url))
            body = ('<!doctype html><html><head><title>DATUM</title></head><body>'
                    '<a href="/config">Config</a><main>DATUM status</main></body></html>')
            return httpx.Response(200, headers={"content-type":"text/html"}, content=body,
                                  request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    config_file = tmp_path / "datum_gateway_config.json"
    config_file.write_text('{"api":{"admin_password":"persisted-datum-password"}}')
    monkeypatch.setattr(main, "DATUM_CONFIG_FILE", str(config_file))
    monkeypatch.setattr(main, "DATUM_ADMIN_PASSWORD", "fallback-ci-password")
    with TestClient(main.app) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert all(not url.endswith("/config") for url in requested)

        open_datum = client.get("/datum/open", follow_redirects=False)
        assert open_datum.status_code == 200
        assert "<code>admin</code>" in open_datum.text
        assert "<code>persisted-datum-password</code>" in open_datum.text
        assert "fallback-ci-password" not in open_datum.text
        assert 'href="/datum/"' in open_datum.text
        assert open_datum.headers["cache-control"].startswith("no-store")

        home = client.get("/datum/")
        assert home.status_code == 200
        assert 'href="/config"' in home.text
        assert "DATUM status" in home.text
        assert all(not url.endswith("/config") for url in requested)

        challenge = client.get("/config", follow_redirects=False)
        assert challenge.status_code == 401
        assert challenge.headers["www-authenticate"].startswith("Digest")

        digest = ('Digest username="admin", realm="DATUM Gateway", nonce="test", '
                  'uri="/config", response="abc", qop=auth, nc=00000001, cnonce="xyz"')
        authenticated = client.get("/config", headers={"Authorization": digest}, follow_redirects=False)
        assert authenticated.status_code == 200
        assert "DATUM CONFIG PAGE" in authenticated.text
        assert forwarded_authorization[-1] == digest
        assert requested[-2:] == [main.DATUM_DASHBOARD_URL + "/config", main.DATUM_DASHBOARD_URL + "/config"]


def test_datum_threads_and_command_keep_native_digest_uri_and_shared_scope(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    requested = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            requested.append((method, url, kwargs.get("headers", {}).get("authorization", "")))
            path = url.split(main.DATUM_DASHBOARD_URL, 1)[-1]
            auth = kwargs.get("headers", {}).get("authorization", "")
            if path in ("/threads", "/cmd") and f'uri="{path}"' not in auth:
                return httpx.Response(401, headers={"www-authenticate": 'Digest realm="DATUM Gateway", nonce="test", qop="auth", algorithm=SHA-256'},
                                      request=httpx.Request(method, url))
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  content="<main>DATUM ADMIN PAGE</main>",
                                  request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        challenge = client.get("/threads", follow_redirects=False)
        assert challenge.status_code == 401
        assert 'domain="/"' in challenge.headers["www-authenticate"]

        digest_threads = ('Digest username="admin", realm="DATUM Gateway", nonce="test", '
                          'uri="/threads", response="abc", qop=auth, nc=00000001, cnonce="xyz"')
        threads = client.get("/threads", headers={"Authorization": digest_threads})
        assert threads.status_code == 200
        assert requested[-1][1] == main.DATUM_DASHBOARD_URL + "/threads"
        assert requested[-1][2] == digest_threads

        digest_cmd = ('Digest username="admin", realm="DATUM Gateway", nonce="test", '
                      'uri="/cmd", response="abc", qop=auth, nc=00000002, cnonce="xyz"')
        command = client.post("/cmd", headers={"Origin": "http://testserver", "Authorization": digest_cmd},
                              data={"csrf": "test"})
        assert command.status_code == 200
        assert requested[-1][1] == main.DATUM_DASHBOARD_URL + "/cmd"
        assert requested[-1][2] == digest_cmd


def test_wallet_generator_and_camera_qr_features_are_present():
    from pathlib import Path
    static = Path(__file__).resolve().parents[1] / "app" / "static"
    html = (static / "index.html").read_text()
    script = (static / "wallet-features.js").read_text()
    assert 'id="wallet-generator"' in html
    css = (static / "styles.css").read_text()
    assert ".panel{display:none}.panel.active{display:block}" in css
    assert ":root{color-scheme:dark" in css
    assert "[object Object]" not in css
    assert 'alt="Knettermans Wallet Generator"' in html
    assert 'id="gen-word-count"' in html
    assert 'value="24" selected' in html
    assert all(f'value="{words}"' in html for words in (12, 15, 18, 21, 24))
    assert "24 words by default" in html
    assert "12, 15, 18, 21 or 24-word BIP39" in html
    assert "21-word BIP39" not in html
    assert "new Uint8Array(byteLength)" in script
    assert "entropyBytesByWordCount={12:16,15:20,18:24,21:28,24:32}" in script
    assert "air-gapped device" in html
    assert 'id="scan-signed-qr"' in html
    assert 'id="show-unsigned-qr"' in html
    assert "crypto-psbt" in script
    assert "BrowserMultiFormatReader" in script
    assert "knettermans-watch-only" in script
    assert 'camera=(self)' in (Path(__file__).resolve().parents[1] / "app" / "main.py").read_text()


def test_dashboard_websocket_routes_cover_knots_and_datum():
    from app.main import app

    websocket_paths = {
        route.path for route in app.routes
        if route.__class__.__name__ == "APIWebSocketRoute"
    }
    assert "/datum/{path:path}" in websocket_paths
    assert "/{path:path}" in websocket_paths


def test_browser_process_polyfill_is_loaded_before_wallet_dependencies():
    from pathlib import Path

    static = Path(__file__).resolve().parents[1] / "app" / "static"
    polyfill = (static / "buffer-polyfill.js").read_text()
    entry = (static / "app.js").read_text()
    assert 'import process from "process"' in polyfill
    assert "globalThis.process = process" in polyfill
    assert entry.index('import "./buffer-polyfill.js"') < entry.index('import * as bitcoin')


def test_datum_is_embedded_in_knatum_shell_without_duplicate_toolbar():
    from pathlib import Path

    static = Path(__file__).resolve().parents[1] / "app" / "static"
    html = (static / "index.html").read_text()
    assert 'id="datum" class="panel dashboard-panel"' in html
    assert '<iframe title="Knettermans Datum" src="/datum/open"' in html
    assert 'href="/wallet#datum" data-tab="datum"' in html
    assert "dashboard-panel-toolbar" not in html
    assert html.count('class="topbar"') == 1
    # Knots, three wallet shortcuts and Datum remain together in the single header.
    for logo in ("knots.jpg", "wallet-generator.webp", "watch-only.svg", "offline-signer.webp", "datum.jpg"):
        assert f"/knatum-assets/logos/{logo}" in html
    main_py = (Path(__file__).resolve().parents[1] / "app" / "main.py").read_text()
    assert "add_knatum_return_link" not in main_py



def test_datum_config_save_uses_native_csrf_and_digest_after_umbrel_host_rewrite(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    forwarded = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            headers = kwargs.get("headers", {})
            content = kwargs.get("content") or b""
            forwarded.append({"method": method, "url": url, "content": content, "headers": headers})
            if b"csrf=datum-native-token" not in content:
                return httpx.Response(403, content=b"DATUM native CSRF validation failed",
                                      request=httpx.Request(method, url))
            return httpx.Response(302, headers={"location": "/config"},
                                  content=b"", request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    browser_origin = "http://192.168.1.208:8080"
    browser_referer = browser_origin + "/datum/config"
    digest = 'Digest username="admin", uri="/config"'
    with TestClient(main.app) as client:
        response = client.post(
            "/config",
            headers={
                "Host": "10.21.21.72:8080", "Origin": browser_origin, "Referer": browser_referer,
                "Sec-Fetch-Site": "same-site", "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": digest,
            },
            content="csrf=datum-native-token&mining_pool_address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            follow_redirects=False,
        )
        rejected = client.post(
            "/config",
            headers={
                "Host": "10.21.21.72:8080", "Origin": browser_origin,
                "Sec-Fetch-Site": "same-site", "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": digest,
            },
            content="csrf=wrong-token&mining_pool_address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            follow_redirects=False,
        )

    assert response.status_code == 302
    assert response.headers["location"] == "/config"
    assert response.content == b""
    assert forwarded[0]["method"] == "POST"
    assert forwarded[0]["url"] == main.DATUM_DASHBOARD_URL + "/config"
    assert forwarded[0]["content"] == b"csrf=datum-native-token&mining_pool_address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
    assert forwarded[0]["headers"]["origin"] == browser_origin
    assert forwarded[0]["headers"]["referer"] == browser_referer
    assert forwarded[0]["headers"]["authorization"] == digest
    assert rejected.status_code == 403
    assert "DATUM native CSRF validation failed" in rejected.text
    assert forwarded[1]["content"] == b"csrf=wrong-token&mining_pool_address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT"


def test_datum_config_form_keeps_native_csrf_field_and_original_post_target(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            page = (
                "<!doctype html><html><head><title>DATUM Config</title></head><body>"
                "<form action='/config' method='post'>"
                "<input type='hidden' name='csrf' value='datum-native-token'>"
                "<input name='mining_pool_address'><button>Save</button></form></body></html>"
            )
            return httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"},
                                  content=page, request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    digest = 'Digest username="admin", uri="/config"'
    with TestClient(main.app) as client:
        response = client.get("/config", headers={"Authorization": digest})
    assert response.status_code == 200
    assert 'action="/config"' in response.text or "action='/config'" in response.text
    assert 'name="csrf" value="datum-native-token"' in response.text or "name='csrf' value='datum-native-token'" in response.text

def test_datum_config_input_theme_keeps_address_field_dark():
    from app import main

    page = '<html><head><title>DATUM config</title></head><body><input id="mining_pool_address"></body></html>'
    styled = main.rewrite_datum_config_style(page)
    assert 'id="knatum-datum-input-theme"' in styled
    assert 'input:not([type="checkbox"])' in styled
    assert '-webkit-autofill' in styled
    assert styled.index('id="knatum-datum-input-theme"') < styled.index("</head>")



def test_datum_status_reports_ready_only_after_config_and_current_template(monkeypatch, tmp_path):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    config_file = tmp_path / "datum_gateway_config.json"
    config_file.write_text(
        '{"bitcoind":{"rpcurl":"10.21.21.70:18447","rpcuser":"knatum","rpcpassword":"secret"},'
        '"mining":{"pool_address":"bc1qexamplepayout"},'
        '"datum":{"pool_host":"","pooled_mining_only":false}}'
    )
    monkeypatch.setattr(main, "DATUM_CONFIG_FILE", str(config_file))
    monkeypatch.setattr(main, "DATUM_API_URL", "http://datum.test:7153/umbrel-api")

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def get(self, url):
            if url.endswith("/umbrel-api"):
                return httpx.Response(200, json={"items": [{"title": "Connections", "text": "1"}]},
                                      request=httpx.Request("GET", url))
            return httpx.Response(200, json={"block_height": 900001, "block_value": 312500000,
                                             "tx_count": 120},
                                  request=httpx.Request("GET", url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        response = client.get("/knatum-api/datum/status")
    assert response.status_code == 200
    assert response.json()["online"] is True
    assert response.json()["configured"] is True
    assert response.json()["node_connected"] is True
    assert response.json()["ready"] is True
    assert response.json()["status"] == "ready"
    assert response.json()["mode"] == "solo"


def test_datum_status_explains_missing_payout_address(monkeypatch, tmp_path):
    from app import main

    config_file = tmp_path / "datum_gateway_config.json"
    config_file.write_text(
        '{"bitcoind":{"rpcurl":"10.21.21.70:18447","rpcuser":"knatum","rpcpassword":"secret"},'
        '"mining":{"pool_address":""},"datum":{"pool_host":"","pooled_mining_only":false}}'
    )
    monkeypatch.setattr(main, "DATUM_CONFIG_FILE", str(config_file))
    state = main.datum_configuration_state()
    assert state["configured"] is False
    assert state["missing"] == ["Bitcoin payout address"]



def test_datum_native_restart_page_is_forwarded_without_knatum_replacement(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    restart_page = b"""<!doctype html><html><head>
      <link rel='stylesheet' href='./assets/style.css'>
      <title>DATUM Gateway Configuration - Restarting</title></head><body>
      <a href="/">Status</a><a href="/config">Config</a>
      <h2>Changes Successful</h2>
      <div>DATUM Gateway is restarting... Please wait a few seconds before continuing.</div>
      <form action='/config' method='get' name='continue_form'><button>Continue</button></form>
      <script>setTimeout(function(){document.continue_form.submit();},10000);</script>
      </body></html>"""
    forwarded = {}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            forwarded.update({"method": method, "url": url, "content": kwargs.get("content")})
            return httpx.Response(302, headers={"content-type": "text/html; charset=utf-8"},
                                  content=restart_page, request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        response = client.post(
            "/config",
            headers={
                "Host": "10.21.21.72:8080", "Origin": "http://192.168.1.208:8080",
                "Sec-Fetch-Site": "same-site", "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": 'Digest username="admin", uri="/config"',
            },
            content="csrf=datum-native-token&datum_pool_port=28916",
            follow_redirects=False,
        )

    assert response.status_code == 302
    assert "DATUM Gateway Configuration - Restarting" in response.text
    assert "Changes Successful" in response.text
    assert "DATUM Gateway is restarting" in response.text
    assert "setTimeout(function()" in response.text
    assert 'href="/datum/"' in response.text
    assert 'action="/config"' in response.text or "action='/config'" in response.text
    assert 'name="knatum_continue" value="1"' in response.text or "name='knatum_continue' value='1'" in response.text
    assert "DATUM configuration saved" not in response.text
    assert forwarded["method"] == "POST"
    assert forwarded["url"] == main.DATUM_DASHBOARD_URL + "/config"
    assert forwarded["content"] == b"csrf=datum-native-token&datum_pool_port=28916"


def test_datum_config_validation_errors_are_not_mistaken_for_restart(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    error_page = b"""<!doctype html><html><head>
      <title>DATUM Gateway Configuration - ERROR</title></head><body>
      <h2>Errors Occurred</h2><div class='err'>Invalid Bitcoin Address</div>
      </body></html>"""

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            return httpx.Response(
                302,
                headers={"content-type": "text/html; charset=utf-8"},
                content=error_page,
                request=httpx.Request(method, url),
            )

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        response = client.post(
            "/config",
            headers={
                "Host": "testserver",
                "Origin": "http://testserver",
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": 'Digest username="admin", uri="/config"',
            },
            content="csrf=datum-native-token&mining_pool_address=not-a-bitcoin-address",
            follow_redirects=False,
        )

    assert response.status_code == 302
    assert "Errors Occurred" in response.text
    assert "Invalid Bitcoin Address" in response.text
    assert "DATUM configuration saved" not in response.text
    assert "window.location.replace" not in response.text


def test_knatum_browser_favicon_uses_existing_knots_pictogram():
    from pathlib import Path
    from fastapi.testclient import TestClient
    from app.main import app

    static = Path(__file__).resolve().parents[1] / "app" / "static"
    html = (static / "index.html").read_text()
    assert 'href="/knatum-assets/logos/knots-favicon.svg?v=0.1.29"' in html
    with TestClient(app) as client:
        response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/svg+xml")
    assert response.content == (static / "logos" / "knots-favicon.svg").read_bytes()


def test_same_site_origin_matches_umbrel_forwarded_public_host():
    same_origin(_request(
        "http://192.168.1.208:8080",
        host="10.21.21.72:8080",
        fetch_site="same-site",
        forwarded_host="192.168.1.208:8080",
        forwarded_proto="http",
    ))


def test_same_site_request_with_wrong_forwarded_host_is_rejected():
    with pytest.raises(HTTPException) as exc:
        same_origin(_request(
            "http://attacker.example",
            host="10.21.21.72:8080",
            fetch_site="same-site",
            forwarded_host="192.168.1.208:8080",
            forwarded_proto="http",
        ))
    assert exc.value.status_code == 403


def test_cross_site_is_rejected_even_when_forwarded_host_matches():
    with pytest.raises(HTTPException) as exc:
        same_origin(_request(
            "http://192.168.1.208:8080",
            host="10.21.21.72:8080",
            fetch_site="cross-site",
            forwarded_host="192.168.1.208:8080",
            forwarded_proto="http",
        ))
    assert exc.value.status_code == 403


def test_knatum_favicon_overrides_upstream_knots_dashboard_icon():
    from app.main import inject_knatum_favicon

    upstream = (
        '<!doctype html><html><head><link rel="icon" href="/old-knots-icon.png">'
        '<title>Knots</title></head><body></body></html>'
    )
    rewritten = inject_knatum_favicon(upstream)
    assert "/knatum-assets/logos/knots-favicon.svg?v=0.1.29" in rewritten
    assert "/old-knots-icon.png" not in rewritten
    assert rewritten.count('rel="icon"') == 1


def test_favicon_endpoint_serves_svg_pictogram():
    from pathlib import Path
    from fastapi.testclient import TestClient
    from app.main import app

    asset = Path(__file__).resolve().parents[1] / "app" / "static" / "logos" / "knots-favicon.svg"
    with TestClient(app) as client:
        response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/svg+xml")
    assert response.content == asset.read_bytes()


def test_knatum_home_rewrites_upstream_knots_favicon(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    upstream_html = (
        '<!doctype html><html><head><link rel="icon" href="/old-favicon.png">'
        '<title>Knots dashboard</title></head><body>Knots</body></html>'
    )

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                content=upstream_html,
                request=httpx.Request(method, url),
            )

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        response = client.get("/")
    assert response.status_code == 200
    assert "/knatum-assets/logos/knots-favicon.svg?v=0.1.29" in response.text
    assert "/old-favicon.png" not in response.text


def test_datum_namespaced_proxy_preserves_native_digest_uri_csrf_and_browser_origin(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    forwarded = {}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            forwarded.update({"method": method, "url": url, "content": kwargs.get("content"),
                              "headers": kwargs.get("headers", {})})
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  content="<main>DATUM CONFIG POST REACHED UPSTREAM</main>",
                                  request=httpx.Request(method, url))

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    with TestClient(main.app) as client:
        response = client.post(
            "/datum/config",
            headers={
                "Host": "10.21.21.72:8080",
                "Origin": "http://192.168.1.208:8080",
                "Referer": "http://192.168.1.208:8080/datum/config",
                "X-Forwarded-Host": "192.168.1.208:8080",
                "X-Forwarded-Proto": "http",
                "Sec-Fetch-Site": "same-site",
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": 'Digest username="admin", uri="/config"',
            },
            content="csrf=datum-native-token&mining_pool_address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        )
    assert response.status_code == 200
    assert "DATUM CONFIG POST REACHED UPSTREAM" in response.text
    assert forwarded["method"] == "POST"
    assert forwarded["url"] == main.DATUM_DASHBOARD_URL + "/config"
    assert forwarded["content"] == b"csrf=datum-native-token&mining_pool_address=1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
    assert forwarded["headers"]["origin"] == "http://192.168.1.208:8080"
    assert forwarded["headers"]["referer"] == "http://192.168.1.208:8080/datum/config"
    assert forwarded["headers"]["authorization"] == 'Digest username="admin", uri="/config"'



def test_datum_restart_continue_target_preserves_digest_uri_through_proxy(monkeypatch):
    import httpx
    from fastapi.testclient import TestClient
    from app import main

    forwarded = {}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def request(self, method, url, **kwargs):
            forwarded.update({"method": method, "url": url, "headers": kwargs.get("headers", {})})
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                content=b"DATUM_CONFIG_RETURNED",
                request=httpx.Request(method, url),
            )

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeAsyncClient)
    digest_uri = "/config?knatum_continue=1"
    with TestClient(main.app) as client:
        response = client.get(
            digest_uri,
            headers={"Authorization": f'Digest username="admin", uri="{digest_uri}"'},
        )

    assert response.status_code == 200
    assert "DATUM_CONFIG_RETURNED" in response.text
    assert forwarded["method"] == "GET"
    assert forwarded["url"] == main.DATUM_DASHBOARD_URL + digest_uri
    assert forwarded["headers"]["authorization"] == f'Digest username="admin", uri="{digest_uri}"'


def test_datum_restart_continue_rewrite_adds_nonempty_digest_query():
    from app import main

    restart_page = (
        '<form action="/config" method="get" name="continue_form"><button>Continue</button></form>'
        '<div>DATUM Gateway is restarting... Please wait.</div>'
    )
    rewritten = main.rewrite_datum_restart_continue_target(restart_page)

    assert 'action="/config"' in rewritten
    assert 'name="knatum_continue" value="1"' in rewritten
    assert 'method="get"' in rewritten
    assert "knatum_continue=1" not in rewritten.split("<form", 1)[1].split(">", 1)[0]
