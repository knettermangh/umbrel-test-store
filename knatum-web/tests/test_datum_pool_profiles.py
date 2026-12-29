import httpx
from fastapi.testclient import TestClient

import app.main as main
from app.main import rewrite_datum_pool_profiles


def pool_config_page():
    """Realistic DATUM config markup, including its nested form layout."""
    return """<!doctype html><html><head><title>DATUM Configuration</title>
<link rel='stylesheet' href='./assets/style.css'></head><body>
<div class='container'><div class='header'><h1>DATUM</h1></div>
<div class='menu-container'><a href='/'>Status</a><a href='/config'>Config</a>
<a href='/clients'>Clients</a><a href='/threads'>Threads</a><a href='/coinbaser'>Coinbaser</a></div></div>
<form action='/config' method='post'><input type='hidden' name='csrf' value='datum-test-token'>
<div class='tables-container'><div class='table-wrapper'><div class='table-container'>
<main>DATUM Configuration</main>
<div class='flex-row'><label for='mining_pool_address' class='label'>Bitcoin Address:</label>
<input maxlength='100' name='mining_pool_address' id='mining_pool_address' value='bc1qtest'></div>
<div class='flex-row'><label for='datum_pool_host' class='label'>Pool Host:</label>
<input maxlength='1023' name='datum_pool_host' id='datum_pool_host' value='pool.example'></div>
<div class='flex-row'><label for='datum_pool_port' class='label'>Pool Port:</label>
<input maxlength='5' name='datum_pool_port' id='datum_pool_port' value='28915'></div>
<div class='flex-row'><label for='datum_pool_pubkey' class='label'>Pool Public Key:</label>
<input maxlength='128' name='datum_pool_pubkey' id='datum_pool_pubkey' value='0123456789abcdef'></div>
<div class='flex-row'><input type='checkbox' id='stratum_vardiff_below_pool_min'>
<label for='stratum_vardiff_below_pool_min' class='label'>Serve miners below pool minimum difficulty</label></div>
<button>Save</button></div></div></div></form></body></html>"""


def test_pool_profiles_are_inserted_before_native_pool_fields():
    result = rewrite_datum_pool_profiles(pool_config_page())
    assert result.count('id="knatum-datum-pool-profiles"') == 1
    assert result.index('id="knatum-datum-pool-profiles"') < result.index("name='datum_pool_host'")
    assert 'id="knatum-pool-profile-select"' in result
    assert 'id="knatum-pool-profile-name"' in result
    assert 'id="knatum-save-pool-profile"' in result
    assert 'id="knatum-delete-pool-profile"' in result
    assert 'type="button" id="knatum-save-pool-profile"' in result
    assert 'type="button" id="knatum-delete-pool-profile"' in result
    assert "localStorage.setItem(storageKey, JSON.stringify(profiles))" in result
    assert 'document.addEventListener("DOMContentLoaded", initializePoolProfiles, { once: true })' in result


def test_pool_profile_initialization_waits_for_native_form_fields():
    result = rewrite_datum_pool_profiles(pool_config_page())
    assert 'if (document.readyState === "loading")' in result
    assert result.index("function initializePoolProfiles()") < result.index(
        'document.addEventListener("DOMContentLoaded", initializePoolProfiles, { once: true })'
    )
    assert 'document.addEventListener("DOMContentLoaded", initializePoolProfiles, { once: true })' in result


def test_pool_profile_injection_is_idempotent():
    once = rewrite_datum_pool_profiles(pool_config_page())
    assert rewrite_datum_pool_profiles(once) == once


def test_pool_profiles_are_not_added_when_native_pool_fields_are_missing():
    page = pool_config_page().replace(
        "name='datum_pool_pubkey' id='datum_pool_pubkey'",
        "name='other' id='other'",
    )
    assert rewrite_datum_pool_profiles(page) == page


def test_fastapi_config_route_returns_injected_realistic_datum_page(monkeypatch):
    class StubAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, url, **kwargs):
            assert method == "GET"
            assert url.endswith("/config")
            return httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                content=pool_config_page().encode("utf-8"),
            )

    monkeypatch.setattr(main.httpx, "AsyncClient", StubAsyncClient)
    response = TestClient(main.app).get("/config")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.text.count('id="knatum-datum-pool-profiles"') == 1
    assert response.text.index('id="knatum-datum-pool-profiles"') < response.text.index(
        "name='datum_pool_host'"
    )
    assert "DOMContentLoaded" in response.text
