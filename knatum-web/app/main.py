"""Knatum web gateway.

The browser handles public-key wallet derivation and PSBT assembly. The server
never accepts mnemonics, passphrases or private keys. It reads the installed Knots
RPC cookie from a read-only mount and performs descriptor-based UTXO scans.
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit, quote
from pathlib import Path
from decimal import Decimal
from typing import Any

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
import httpx
from websockets.exceptions import ConnectionClosed
from websockets.legacy.client import connect as websocket_connect
from pydantic import BaseModel, Field

STATIC = Path(__file__).resolve().parent / "static"
RPC_URL = os.environ.get("KNOTS_RPC_URL", "http://10.21.21.70:18447").rstrip("/")
RPC_COOKIE_FILE = os.environ.get("KNOTS_RPC_COOKIE_FILE", "/run/knots/.cookie")
RPC_USER = os.environ.get("KNOTS_RPC_USER", "")
RPC_PASS = os.environ.get("KNOTS_RPC_PASS", "")
RPC_TIMEOUT = float(os.environ.get("KNOTS_RPC_TIMEOUT", "15"))
KNOTS_DASHBOARD_URL = os.environ.get("KNOTS_DASHBOARD_URL", "http://10.21.21.70:3000").rstrip("/")
DATUM_DASHBOARD_URL = os.environ.get("DATUM_DASHBOARD_URL", "http://10.21.21.71:7152").rstrip("/")
DATUM_API_URL = os.environ.get("DATUM_API_URL", "http://10.21.21.71:7152/umbrel-api").rstrip("/")
DATUM_ADMIN_PASSWORD = os.environ.get("DATUM_ADMIN_PASSWORD", "")
DATUM_CONFIG_FILE = os.environ.get("DATUM_CONFIG_FILE", "/run/datum/datum_gateway_config.json")
logger = logging.getLogger("knatum.proxy")
app = FastAPI(title="Knatum", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/knatum-assets", StaticFiles(directory=STATIC), name="knatum-assets")


@app.get("/favicon.ico", include_in_schema=False)
def knatum_favicon():
    """Serve an SVG browser favicon containing the existing Knots pictogram."""
    return FileResponse(
        STATIC / "logos" / "knots-favicon.svg",
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=0, must-revalidate"},
    )
READ_METHODS = {"getblockchaininfo", "getnetworkinfo", "getmempoolinfo", "getblockcount", "getmininginfo", "getdescriptorinfo", "scantxoutset", "gettxout", "getblockhash", "getblockheader", "deriveaddresses", "analyzepsbt"}
WALLET_METHODS = {"listwallets", "loadwallet", "createwallet", "listdescriptors", "importdescriptors", "rescanblockchain", "getwalletinfo", "getbalances", "listtransactions", "listunspent", "listreceivedbyaddress", "listsinceblock", "gettransaction", "getaddressinfo", "getnewaddress", "walletcreatefundedpsbt", "walletprocesspsbt", "lockunspent"}


def _origin_matches_host(origin: str, host: str, scheme_hint: str | None = None) -> bool:
    """Compare a browser Origin with a host authority, including default ports."""
    try:
        parsed_origin = urlsplit(origin)
        parsed_host = urlsplit("//" + host)
        if (
            parsed_origin.scheme.lower() not in {"http", "https"}
            or not parsed_origin.hostname
            or not parsed_host.hostname
            or parsed_origin.username is not None
            or parsed_origin.password is not None
            or parsed_origin.path not in ("", "/")
            or parsed_origin.query
            or parsed_origin.fragment
        ):
            return False
        scheme = parsed_origin.scheme.lower()
        if scheme_hint and (scheme_hint not in {"http", "https"} or scheme != scheme_hint):
            return False
        origin_port = parsed_origin.port or (443 if scheme == "https" else 80)
        host_port = parsed_host.port or (443 if scheme == "https" else 80)
        return (
            parsed_origin.hostname.rstrip(".").lower()
            == parsed_host.hostname.rstrip(".").lower()
            and origin_port == host_port
        )
    except ValueError:
        return False


def same_origin(request: Request) -> None:
    """Validate browser Origin against the public host preserved by Umbrel.

    Umbrel's app proxy can replace Host with the internal app-container address.
    In that deployment, X-Forwarded-Host is the public authority the browser
    actually addressed. Accept it only with browser Fetch Metadata that is
    same-origin or same-site, and still reject every explicit cross-site POST.
    """
    origin = request.headers.get("origin", "").strip()
    host = request.headers.get("host", "").strip()
    fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    forwarded_host = request.headers.get("x-forwarded-host", "").split(",", 1)[0].strip()
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()

    if fetch_site == "cross-site":
        raise HTTPException(status_code=403, detail="Same-origin request required")

    if origin and host and _origin_matches_host(origin, host):
        return

    # Host may be rewritten by Umbrel. In that case the Origin must match
    # the public authority forwarded by its app proxy; same-site alone is
    # never enough to authorize a mutation.
    if (
        origin
        and forwarded_host
        and fetch_site in {"same-origin", "same-site"}
        and _origin_matches_host(origin, forwarded_host, forwarded_proto or None)
    ):
        return

    # Retain the narrow same-origin fallback for Umbrel proxy versions that
    # rewrite Host but do not provide X-Forwarded-Host.
    if origin and fetch_site == "same-origin":
        return

    logger.warning(
        "Rejected state-changing request: path=%s host=%s origin=%s forwarded_host=%s "
        "forwarded_proto=%s fetch_site=%s",
        request.url.path, host, origin, forwarded_host, forwarded_proto, fetch_site,
    )
    raise HTTPException(status_code=403, detail="Same-origin request required")


def rpc(method: str, params: list[Any] | None = None, timeout: float | None = None, wallet: str | None = None) -> Any:
    allowed = READ_METHODS | {"finalizepsbt", "testmempoolaccept", "decoderawtransaction", "sendrawtransaction"} | WALLET_METHODS
    if method not in allowed:
        raise HTTPException(status_code=404, detail="RPC method is not exposed")
    if wallet and (method not in WALLET_METHODS - {"listwallets", "loadwallet", "createwallet"} or not re.fullmatch(r"knettermans_watchonly_[0-9a-f]{8}_[0-9a-f]{8}", wallet)):
        raise HTTPException(status_code=400, detail="Invalid watch-only wallet RPC target")
    if not wallet and method in {"listdescriptors", "importdescriptors", "rescanblockchain", "getwalletinfo", "getbalances", "listtransactions", "listunspent", "listreceivedbyaddress", "listsinceblock", "gettransaction", "getaddressinfo", "getnewaddress", "walletcreatefundedpsbt", "walletprocesspsbt", "lockunspent"}:
        raise HTTPException(status_code=400, detail="Wallet-scoped RPC requires a wallet target")
        raise HTTPException(status_code=404, detail="RPC method is not exposed")
    try:
        cookie = Path(RPC_COOKIE_FILE).read_text(encoding="utf-8").strip()
        if ":" not in cookie:
            raise ValueError("Malformed RPC cookie")
        auth = cookie.encode()
    except OSError:
        if RPC_USER and RPC_PASS:
            auth = f"{RPC_USER}:{RPC_PASS}".encode()
        else:
            raise HTTPException(status_code=503, detail="Knots RPC authentication is not configured") from None
    import base64
    payload = json.dumps({"jsonrpc": "1.0", "id": "knatum", "method": method, "params": params or []}).encode()
    request = urllib.request.Request(
        (RPC_URL + ("/wallet/" + quote(wallet, safe="") if wallet else "")), data=payload,
        headers={"Authorization": "Basic " + base64.b64encode(auth).decode("ascii"),
                 "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout or RPC_TIMEOUT) as response:
            data = json.loads(response.read(4_000_000))
    except urllib.error.HTTPError as exc:
        # Bitcoin Core/Knots can return HTTP 500 with a useful JSON-RPC error
        # body. Preserve the method, RPC error code and message so wallet
        # failures can be diagnosed without exposing credentials or request data.
        try:
            raw_error = exc.read(65536).decode("utf-8", errors="replace")
            error_data = json.loads(raw_error) if raw_error else {}
            rpc_error = error_data.get("error") if isinstance(error_data, dict) else None
        except (OSError, ValueError, TypeError):
            rpc_error = None
        if isinstance(rpc_error, dict):
            rpc_code = rpc_error.get("code")
            rpc_message = str(rpc_error.get("message") or "RPC error")[:240]
            logger.error("Knots RPC %s failed: HTTP %s, RPC code %s: %s",
                         method, exc.code, rpc_code, rpc_message)
            detail = f"Knots RPC {method} failed (HTTP {exc.code}, code {rpc_code}): {rpc_message}"
        else:
            logger.error("Knots RPC %s failed with HTTP %s and no readable JSON-RPC error body",
                         method, exc.code)
            detail = f"Knots RPC {method} failed with HTTP {exc.code}; no JSON-RPC error details were returned"
        raise HTTPException(status_code=502, detail=detail) from None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        logger.exception("Could not reach Knots RPC while calling %s", method)
        raise HTTPException(status_code=502, detail=f"Could not reach Knots RPC ({method})") from None
    if data.get("error"):
        rpc_error = data["error"] or {}
        rpc_code = rpc_error.get("code")
        message = str(rpc_error.get("message", "RPC error"))[:240]
        logger.error("Knots RPC %s returned JSON-RPC error code %s: %s", method, rpc_code, message)
        raise HTTPException(status_code=502, detail=f"Knots RPC {method} error (code {rpc_code}): {message}")
    return data.get("result")


class WalletScan(BaseModel):
    account_xpub: str = Field(min_length=100, max_length=120)
    fingerprint: str = Field(pattern=r"^[0-9a-fA-F]{8}$")
    range_end: int = Field(default=5000, ge=75, le=5000)


class WalletUnlockRequest(BaseModel):
    account_xpub: str = Field(min_length=100, max_length=120)
    fingerprint: str = Field(pattern=r"^[0-9a-fA-F]{8}$")


class WalletPsbtRequest(BaseModel):
    account_xpub: str = Field(min_length=100, max_length=120)
    fingerprint: str = Field(pattern=r"^[0-9a-fA-F]{8}$")
    destination: str = Field(min_length=14, max_length=128)
    amount_sats: int = Field(gt=0, le=21_000_000 * 100_000_000)
    fee_rate_sat_vb: Decimal = Field(default=Decimal("2"), gt=Decimal("0"), le=Decimal("1000000"))
    amount_mode: str = Field(default="recipient", pattern=r"^(recipient|total)$")
    total_spend_sats: int | None = Field(default=None, gt=0, le=21_000_000 * 100_000_000)
    change_index: int = Field(ge=0, lt=5000)
    selected_outpoints: list[dict[str, Any]] = Field(default_factory=list, max_length=1000)


class FinalizeRequest(BaseModel):
    psbt: str = Field(min_length=20, max_length=2_000_000)


class BroadcastRequest(BaseModel):
    raw_tx_hex: str = Field(min_length=20, max_length=8_000_000, pattern=r"^(?:[0-9a-fA-F]{2})+$")
    txid: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")
    confirmed: bool = False


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith("/wallet"):
        return response
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response



def current_datum_admin_password() -> str:
    """Read the actual persisted DATUM password; use APP_PASSWORD only as a safe fallback."""
    try:
        config = json.loads(Path(DATUM_CONFIG_FILE).read_text(encoding="utf-8"))
        password = config.get("api", {}).get("admin_password")
        if isinstance(password, str) and password and password != "umbrel":
            return password
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return DATUM_ADMIN_PASSWORD


def rewrite_datum_root_paths(content: str, prefix: str) -> str:
    """Keep DATUM navigation, stylesheets and assets inside its reverse-proxy namespace."""
    if not prefix:
        return content

    # DATUM's Status/Home control points to the upstream root. In Knatum that
    # root belongs to Knots, so rewrite exact root-only URLs to DATUM's root.
    content = re.sub(
        r'(?P<lead>["\'\x60(=])/(?P<quote>["\'\x60])',
        lambda match: match.group("lead") + prefix + "/" + match.group("quote"),
        content,
    )

    # Some DATUM admin templates use relative asset paths. Because /config,
    # /clients and /threads must stay at the origin root for HTTP Digest, those
    # relative URLs would otherwise resolve against Knots (and lose DATUM CSS).
    relative_asset = re.compile(
        r'(?P<attr>\b(?:href|src)\s*=\s*)(?P<quote>["\'\x60])'
        r'(?!/|#|[a-z][a-z0-9+.-]*:)(?P<path>(?:\./)?(?:assets|static|css|js|fonts|images)/[^"\'\x60]+)(?P=quote)',
        re.IGNORECASE,
    )
    content = relative_asset.sub(
        lambda match: match.group("attr") + match.group("quote")
        + prefix + "/" + match.group("path").removeprefix("./") + match.group("quote"),
        content,
    )

    # Rewrite remaining root-relative paths, but preserve routes whose exact
    # URI is part of DATUM's Digest authentication contract.
    pattern = re.compile(
        r"""(?P<lead>["'\x60(=])/(?!(?:/|datum(?:/|["'?#])|knatum-assets(?:/|["'?#])|wallet(?:/|["'?#])|config(?:/|["'?#])|clients(?:/|["'?#])|threads(?:/|["'?#])|cmd(?:/|["'?#])|knatum-api(?:/|["'?#])))(?P<path>[A-Za-z0-9._~!$&()*+,;=:@%/?#-]+)"""
    )
    return pattern.sub(lambda match: match.group("lead") + prefix + "/" + match.group("path"), content)


def rewrite_datum_miner_endpoint_label(content: str) -> str:
    """Change only DATUM's displayed Stratum endpoint port to the published host port."""
    return re.sub(
        r"(stratum\+tcp://[A-Za-z0-9.-]+):\d+\b",
        r"\1:24338",
        content,
        flags=re.IGNORECASE,
    )


def rewrite_datum_config_label(content: str) -> str:
    """Put the rented-rig explanation on its own line in DATUM's config form."""
    original = (
        "Serve miners below the pool's minimum difficulty "
        "(work stays committed at the minimum; recommended for rented rigs)"
    )
    replacement = (
        "Serve miners below the pool's minimum difficulty"
        "<br>(work stays committed at the minimum; recommended for rented rigs)"
    )
    return content.replace(original, replacement)



def rewrite_datum_pool_profiles(content: str) -> str:
    """Add browser-local pool profile controls only to DATUM's native config page."""
    if 'id="knatum-datum-pool-profiles"' in content:
        return content

    required_fields = ("datum_pool_host", "datum_pool_port", "datum_pool_pubkey")
    if not all(re.search(r'\bname\s*=\s*["\']' + re.escape(field) + r'["\']', content, re.IGNORECASE)
               or re.search(r'\bid\s*=\s*["\']' + re.escape(field) + r'["\']', content, re.IGNORECASE)
               for field in required_fields):
        return content

    host_match = re.search(
        r'<input\b(?=[^>]*\b(?:name|id)\s*=\s*["\']datum_pool_host["\'])[^>]*>',
        content,
        re.IGNORECASE,
    )
    if not host_match:
        return content
    row_start = content.rfind("<div", 0, host_match.start())
    if row_start < 0:
        return content

    controls = r'''
<div id="knatum-datum-pool-profiles" class="knatum-pool-profiles" style="border:1px solid #444;border-radius:8px;padding:14px;margin:12px 0 18px">
  <div class="flex-row" style="align-items:center;gap:12px;flex-wrap:wrap">
    <label for="knatum-pool-profile-select" class="label" style="flex:1;min-width:180px">Saved Pool Profiles</label>
    <select id="knatum-pool-profile-select" style="flex:2;min-width:220px"><option value="">Select a saved pool…</option></select>
  </div>
  <div class="flex-row" style="align-items:center;gap:12px;flex-wrap:wrap;margin-top:10px">
    <label for="knatum-pool-profile-name" class="label" style="flex:1;min-width:180px">Profile Name</label>
    <input id="knatum-pool-profile-name" type="text" maxlength="80" placeholder="e.g. My pool" style="flex:2;min-width:220px">
  </div>
  <div class="flex-row" style="gap:10px;flex-wrap:wrap;margin-top:12px">
    <button type="button" id="knatum-save-pool-profile">Save Pool Profile</button>
    <button type="button" id="knatum-delete-pool-profile">Delete Pool Profile</button>
    <span id="knatum-pool-profile-status" role="status" aria-live="polite" style="align-self:center"></span>
  </div>
</div>
<script id="knatum-datum-pool-profile-script">
(function () {
  "use strict";
  function initializePoolProfiles() {
  var root = document.getElementById("knatum-datum-pool-profiles");
  if (!root || root.dataset.initialized === "true") return;
  root.dataset.initialized = "true";
  var fields = {
    host: document.querySelector('input[name="datum_pool_host"], #datum_pool_host'),
    port: document.querySelector('input[name="datum_pool_port"], #datum_pool_port'),
    pubkey: document.querySelector('input[name="datum_pool_pubkey"], #datum_pool_pubkey')
  };
  if (!fields.host || !fields.port || !fields.pubkey) {
    root.hidden = true;
    return;
  }
  var select = document.getElementById("knatum-pool-profile-select");
  var nameInput = document.getElementById("knatum-pool-profile-name");
  var status = document.getElementById("knatum-pool-profile-status");
  var storageKey = "knatum-datum-pool-profiles";
  var profiles = [];
  try {
    var saved = JSON.parse(window.localStorage.getItem(storageKey) || "[]");
    if (Array.isArray(saved)) profiles = saved.filter(function (item) {
      return item && typeof item.name === "string" &&
        typeof item.host === "string" && typeof item.port === "string" &&
        typeof item.pubkey === "string";
    });
  } catch (error) {
    status.textContent = "Browser storage is unavailable.";
  }
  function show(message) { status.textContent = message; }
  function refresh(selectedName) {
    select.innerHTML = '<option value="">Select a saved pool…</option>';
    profiles.forEach(function (profile) {
      var option = document.createElement("option");
      option.value = profile.name;
      option.textContent = profile.name;
      select.appendChild(option);
    });
    if (selectedName && profiles.some(function (item) { return item.name === selectedName; })) {
      select.value = selectedName;
    }
  }
  function persist() {
    try {
      window.localStorage.setItem(storageKey, JSON.stringify(profiles));
      return true;
    } catch (error) {
      show("Could not save profiles in browser storage.");
      return false;
    }
  }
  select.addEventListener("change", function () {
    var profile = profiles.find(function (item) { return item.name === select.value; });
    if (!profile) return;
    fields.host.value = profile.host;
    fields.port.value = profile.port;
    fields.pubkey.value = profile.pubkey;
    [fields.host, fields.port, fields.pubkey].forEach(function (field) {
      field.dispatchEvent(new Event("input", { bubbles: true }));
      field.dispatchEvent(new Event("change", { bubbles: true }));
    });
    nameInput.value = profile.name;
    show("Loaded profile. Save the DATUM configuration below to apply it.");
  });
  document.getElementById("knatum-save-pool-profile").addEventListener("click", function () {
    var name = nameInput.value.trim();
    var host = fields.host.value.trim();
    var port = fields.port.value.trim();
    var pubkey = fields.pubkey.value.trim();
    if (!name) { show("Enter a name for this pool profile."); nameInput.focus(); return; }
    if (!host || !port || !pubkey) { show("Enter the Pool Host, Port and Pubkey before saving."); return; }
    var existing = profiles.findIndex(function (item) { return item.name.toLowerCase() === name.toLowerCase(); });
    var profile = { name: name, host: host, port: port, pubkey: pubkey };
    if (existing >= 0) profiles[existing] = profile;
    else profiles.push(profile);
    if (!persist()) return;
    refresh(name);
    nameInput.value = name;
    show(existing >= 0 ? "Pool profile updated in this browser." : "Pool profile saved in this browser.");
  });
  document.getElementById("knatum-delete-pool-profile").addEventListener("click", function () {
    var name = select.value;
    if (!name) { show("Select a saved pool profile first."); return; }
    if (!window.confirm('Delete the saved pool profile "' + name + '"?')) return;
    profiles = profiles.filter(function (item) { return item.name !== name; });
    if (!persist()) return;
    refresh("");
    nameInput.value = "";
    show("Saved pool profile deleted. The active DATUM configuration was not changed.");
  });
  refresh("");
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initializePoolProfiles, { once: true });
  } else {
    initializePoolProfiles();
  }
}());
</script>
'''
    content = content[:row_start] + controls + content[row_start:]
    return content

def rewrite_datum_config_style(content: str) -> str:
    """Keep editable DATUM fields dark, including focused and browser-autofilled inputs."""
    style = (
        '<style id="knatum-datum-input-theme">'
        'input:not([type="checkbox"]),select{color:#fff!important;background-color:#050505!important;'
        'caret-color:#fff!important;color-scheme:dark}'
        'input:not([type="checkbox"]):focus,select:focus{color:#fff!important;'
        'background-color:#111!important;outline-color:#a65d0d}'
        'input:-webkit-autofill,input:-webkit-autofill:hover,input:-webkit-autofill:focus{'
        '-webkit-text-fill-color:#fff!important;-webkit-box-shadow:0 0 0 1000px #050505 inset!important;'
        'caret-color:#fff!important}'
        '</style>'
    )
    if 'id="knatum-datum-input-theme"' in content:
        return content
    match = re.search(r"</head\s*>", content, re.IGNORECASE)
    if match:
        return content[:match.start()] + style + content[match.start():]
    return style + content


def inject_knatum_favicon(content: str) -> str:
    """Replace upstream Knots favicon declarations with Knatum's own pictogram."""
    content = re.sub(
        r"""<link\b(?=[^>]*\brel\s*=\s*["'](?:shortcut\s+)?icon["'])[^>]*>""",
        "",
        content,
        flags=re.IGNORECASE,
    )
    link = '<link rel="icon" type="image/svg+xml" href="/knatum-assets/logos/knots-favicon.svg?v=0.1.29">'
    head = re.search(r"</head\s*>", content, re.IGNORECASE)
    if head:
        return content[:head.start()] + link + content[head.start():]
    return link + content


def rewrite_datum_restart_continue_target(content: str) -> str:
    """Add a real GET form field so the browser preserves DATUM's Digest URI.

    A GET form replaces any query string in its action with the serialized form
    fields. Putting knatum_continue=1 in the action alone is therefore lost when
    DATUM's native Continue form has no controls. A hidden field makes Chromium
    submit /config?knatum_continue=1, which the proxy can forward unchanged.
    """
    if "DATUM Gateway is restarting" not in content:
        return content
    if re.search(r'name\s*=\s*["\']knatum_continue["\']', content, re.IGNORECASE):
        return content

    pattern = re.compile(
        r'(<form\b[^>]*\baction\s*=\s*)(["\'])/config\2([^>]*>)',
        re.IGNORECASE,
    )

    def add_continue_field(match: re.Match[str]) -> str:
        opening = match.group(1) + match.group(2) + "/config" + match.group(2) + match.group(3)
        if not re.search(r'\bmethod\s*=\s*["\']?get\b', opening, re.IGNORECASE):
            return match.group(0)
        return opening + '<input type="hidden" name="knatum_continue" value="1">'

    return pattern.sub(add_continue_field, content, count=1)

async def reverse_proxy(request: Request, upstream_base: str, prefix: str, path: str = "") -> Response:
    target = upstream_base + ("/" + path if path else "/")
    if request.url.query:
        target += "?" + request.url.query
    excluded = {"host", "content-length", "connection", "transfer-encoding"}
    headers = {k: v for k, v in request.headers.items() if k.lower() not in excluded}
    headers["X-Forwarded-Prefix"] = prefix
    headers["X-Forwarded-Host"] = request.headers.get("host", "")
    headers["X-Forwarded-Proto"] = request.url.scheme
    # DATUM validates its own per-process CSRF token and HTTP Digest credentials.
    # Preserve the browser's real Origin/Referer instead of impersonating the
    # upstream service; the Knots dashboard retains its existing proxy headers.
    if prefix != "/datum":
        headers["Origin"] = upstream_base
        headers["Referer"] = upstream_base + "/"
    try:
        async with httpx.AsyncClient(timeout=60, follow_redirects=False) as client:
            upstream = await client.request(request.method, target, headers=headers, content=await request.body())
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Dashboard service is not available") from None
    content = upstream.content
    content_type = upstream.headers.get("content-type", "").lower()
    should_rewrite_text = any(t in content_type for t in ("text/html", "text/css", "javascript", "application/json", "manifest"))
    try:
        decoded = content.decode("utf-8") if should_rewrite_text or request.url.path == "/" else ""
        # Preserve upstream dashboard HTML; its dock is built into the React app.
        is_html = "text/html" in content_type or (
            request.url.path == "/" and bool(re.match(r"\s*(?:<!doctype\s+html|<html\b)", decoded, re.IGNORECASE))
        )
        if should_rewrite_text and decoded:
            for root in ("/api/", "/assets/", "/static/", "/favicon", "/manifest", "/_next/"):
                decoded = decoded.replace('"' + root, '"' + prefix + root)
                decoded = decoded.replace("'" + root, "'" + prefix + root)
                decoded = decoded.replace('href="' + root, 'href="' + prefix + root)
                decoded = decoded.replace('src="' + root, 'src="' + prefix + root)
                decoded = decoded.replace("url(" + root, "url(" + prefix + root)
        # The root route intentionally displays the upstream Knots UI. Override
        # its upstream favicon too; editing only /wallet leaves the active tab unchanged.
        if prefix == "" and request.url.path == "/" and is_html and decoded:
            decoded = inject_knatum_favicon(decoded)
        if prefix == "/datum" and should_rewrite_text and decoded:
            decoded = rewrite_datum_miner_endpoint_label(decoded)
            decoded = rewrite_datum_root_paths(decoded, prefix)
            if "DATUM Gateway is restarting" in decoded:
                decoded = rewrite_datum_restart_continue_target(decoded)
            if request.url.path == "/config" and "text/html" in content_type:
                decoded = rewrite_datum_config_label(decoded)
                decoded = rewrite_datum_pool_profiles(decoded)
                decoded = rewrite_datum_config_style(decoded)
        if decoded and (should_rewrite_text or is_html):
            content = decoded.encode("utf-8")
    except UnicodeDecodeError:
        pass
    response_headers = {}
    blocked = {"content-length", "content-encoding", "transfer-encoding", "connection", "keep-alive", "server", "date", "x-frame-options"}
    for key, value in upstream.headers.items():
        if key.lower() not in blocked and key.lower() != "location" and key.lower() != "set-cookie":
            response_headers[key] = value
    csp = response_headers.get("content-security-policy")
    if csp:
        response_headers["content-security-policy"] = re.sub(
            r"frame-ancestors\s+[^;]+", "frame-ancestors 'self'", csp, flags=re.IGNORECASE
        )
    # Share DATUM's Digest protection space across its admin pages on this origin.
    # The Digest response remains bound to the exact URI and is verified upstream.
    digest_challenge = response_headers.get("www-authenticate")
    if upstream.status_code == 401 and digest_challenge and digest_challenge.lower().startswith("digest "):
        if "domain=" not in digest_challenge.lower():
            response_headers["www-authenticate"] = digest_challenge + ', domain="/"'

    location = upstream.headers.get("location")
    if location:
        if location.startswith("/") and prefix and not location.startswith(prefix + "/") and not location.startswith(("/config", "/clients", "/threads", "/cmd")):
            location = prefix + location
        elif location.startswith(upstream_base):
            location = prefix + location[len(upstream_base):]
        response_headers["location"] = location
    cookie = upstream.headers.get("set-cookie")
    if cookie:
        # Keep DATUM's native cookie scope. Its pages intentionally retain
        # root-level /config, /clients, /threads and /cmd authentication URIs.
        response_headers["set-cookie"] = (
            cookie if prefix == "/datum"
            else cookie.replace("Path=/;", "Path=" + prefix + "/;")
        )
    return Response(content, status_code=upstream.status_code, headers=response_headers)


async def websocket_proxy(websocket: WebSocket, upstream_base: str, upstream_path: str | None = None) -> None:
    """Bridge a browser WebSocket to the dashboard without terminating its stream."""
    target = upstream_base.replace("http://", "ws://", 1).replace("https://", "wss://", 1)
    target += upstream_path if upstream_path is not None else websocket.url.path
    if websocket.url.query:
        target += "?" + websocket.url.query

    excluded = {"host", "connection", "upgrade", "sec-websocket-key",
                "sec-websocket-version", "sec-websocket-extensions",
                "sec-websocket-protocol", "content-length", "origin"}
    headers = [(key, value) for key, value in websocket.headers.items()
               if key.lower() not in excluded]
    headers.extend([
        ("Origin", upstream_base),
        ("X-Forwarded-Host", websocket.headers.get("host", "")),
        ("X-Forwarded-Proto", websocket.url.scheme),
    ])
    protocols = websocket.headers.get("sec-websocket-protocol", "")
    subprotocols = [item.strip() for item in protocols.split(",") if item.strip()]
    upstream = None
    try:
        upstream = await websocket_connect(
            target,
            extra_headers=headers,
            subprotocols=subprotocols or None,
            origin=upstream_base,
            open_timeout=10,
            close_timeout=2,
            ping_interval=None,
            max_size=None,
        )
        accept_args = {"subprotocol": upstream.subprotocol} if upstream.subprotocol else {}
        await websocket.accept(**accept_args)

        async def browser_to_dashboard():
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    return
                if message.get("text") is not None:
                    await upstream.send(message["text"])
                elif message.get("bytes") is not None:
                    await upstream.send(message["bytes"])

        async def dashboard_to_browser():
            async for message in upstream:
                if isinstance(message, str):
                    await websocket.send_text(message)
                else:
                    await websocket.send_bytes(message)

        tasks = {
            asyncio.create_task(browser_to_dashboard()),
            asyncio.create_task(dashboard_to_browser()),
        }
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            if task.cancelled():
                continue
            error = task.exception()
            if error and not isinstance(error, (WebSocketDisconnect, ConnectionClosed)):
                raise error
    except (WebSocketDisconnect, ConnectionClosed):
        pass
    except Exception:
        logger.exception("Dashboard WebSocket proxy failed for %s", websocket.url.path)
        if websocket.client_state.name == "CONNECTED":
            await websocket.close(code=1011, reason="Dashboard WebSocket unavailable")
    finally:
        if upstream is not None:
            await upstream.close()


@app.websocket("/datum/{path:path}")
async def datum_dashboard_websocket(path: str, websocket: WebSocket):
    await websocket_proxy(websocket, DATUM_DASHBOARD_URL, "/" + path)


@app.websocket("/{path:path}")
async def knots_dashboard_websocket(path: str, websocket: WebSocket):
    # The browser dashboard uses same-origin WebSockets for live node state.
    await websocket_proxy(websocket, KNOTS_DASHBOARD_URL)


@app.api_route("/datum", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def datum_root(request: Request):
    return RedirectResponse("/datum/", status_code=307)



@app.get("/datum/open", response_class=HTMLResponse)
async def datum_open():
    """Show copyable DATUM admin credentials before entering its unauthenticated status dashboard."""
    admin_password = current_datum_admin_password()
    if not admin_password:
        return HTMLResponse(
            "<!doctype html><title>DATUM credentials unavailable</title>"
            "<h1>DATUM admin credentials unavailable</h1>"
            "<p>Umbrel did not provide the generated app password. Check the Knatum app environment.</p>",
            status_code=503,
            headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        )
    password = html.escape(admin_password)
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>Knettermans Datum — Admin credentials</title>'
        '<style>:root{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0e13;color:#edf2f7;font:16px/1.5 system-ui,sans-serif}'
        'main{width:min(560px,calc(100% - 40px));padding:28px;background:#151b24;border:1px solid #2b3543;border-radius:16px}'
        'p{color:#aab6c5}.credential{display:grid;gap:6px;margin:18px 0}code{display:block;padding:13px;background:#0b1017;border:1px solid #344153;border-radius:8px;overflow-wrap:anywhere;user-select:all;color:#fff}'
        'a{display:inline-block;margin-top:12px;padding:11px 16px;border-radius:8px;background:#a65d0d;color:white;text-decoration:none;font-weight:650}</style>'
        '</head><body><main><h1>Knettermans Datum</h1>'
        '<p>Copy these administrator credentials. The dashboard opens without a login; Datum asks for them only when you open Configuration.</p>'
        '<div class="credential"><strong>Username</strong><code>admin</code></div>'
        '<div class="credential"><strong>Password</strong><code>' + password + '</code></div>'
        '<p>Keep this page available so you can copy the password when Configuration asks for it.</p>'
        '<a href="/datum/">Continue to Datum</a></main></body></html>'
    )
    return HTMLResponse(page, headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"})


@app.api_route("/config", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def datum_config_auth_route(request: Request):
    """Forward DATUM's native /config form, CSRF token, Digest auth and restart response."""
    return await reverse_proxy(request, DATUM_DASHBOARD_URL, "/datum", "config")


@app.api_route("/clients", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def datum_clients_auth_route(request: Request):
    """Forward DATUM's native /clients endpoint and its own authorization checks."""
    return await reverse_proxy(request, DATUM_DASHBOARD_URL, "/datum", "clients")


@app.api_route("/threads", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def datum_threads_auth_route(request: Request):
    """Forward DATUM's native /threads endpoint and its own authorization checks."""
    return await reverse_proxy(request, DATUM_DASHBOARD_URL, "/datum", "threads")


@app.api_route("/cmd", methods=["POST", "PUT", "PATCH", "OPTIONS"])
async def datum_command_auth_route(request: Request):
    """Forward DATUM's native /cmd CSRF token and Digest authorization unchanged."""
    return await reverse_proxy(request, DATUM_DASHBOARD_URL, "/datum", "cmd")


@app.api_route("/datum/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def datum_proxy(path: str, request: Request):
    # Mutating DATUM endpoints enforce their own CSRF tokens and Digest auth.
    return await reverse_proxy(request, DATUM_DASHBOARD_URL, "/datum", path)


@app.get("/")
async def knots_home(request: Request):
    return await reverse_proxy(request, KNOTS_DASHBOARD_URL, "")


@app.get("/wallet")
@app.get("/wallet/")
def wallet_workspace():
    return FileResponse(STATIC / "index.html")


@app.get("/signer")
def signer_workspace():
    return RedirectResponse("/wallet#signer", status_code=307)


@app.get("/knatum-api/health")
def health():
    return {"status": "ok", "rpc_auth_configured": Path(RPC_COOKIE_FILE).is_file() or bool(RPC_USER and RPC_PASS)}


@app.get("/knatum-api/node/status")
def node_status():
    # Keep dashboard checks short; optional metrics must not block node reachability.
    chain = rpc("getblockchaininfo", timeout=5)
    try:
        network = rpc("getnetworkinfo", timeout=3)
    except HTTPException:
        network = {}
    try:
        mempool = rpc("getmempoolinfo", timeout=3)
    except HTTPException:
        mempool = {}
    return {"chain": chain, "network": {"connections": network.get("connections"), "subversion": network.get("subversion")},
            "mempool": {"size": mempool.get("size"), "bytes": mempool.get("bytes")}}

def datum_configuration_state() -> dict[str, Any]:
    """Return non-secret readiness facts from the persisted DATUM configuration."""
    try:
        config = json.loads(Path(DATUM_CONFIG_FILE).read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise ValueError("DATUM config must be an object")
    except (OSError, ValueError, TypeError):
        return {"configured": False, "mode": "unknown", "missing": ["DATUM configuration file"]}

    bitcoind = config.get("bitcoind") if isinstance(config.get("bitcoind"), dict) else {}
    mining = config.get("mining") if isinstance(config.get("mining"), dict) else {}
    datum = config.get("datum") if isinstance(config.get("datum"), dict) else {}
    payout_address = mining.get("pool_address")
    rpc_fields = ("rpcurl", "rpcuser", "rpcpassword")
    rpc_configured = all(
        isinstance(bitcoind.get(key), str)
        and bool(bitcoind.get(key).strip())
        and "auto-configure-on-install" not in bitcoind.get(key, "")
        for key in rpc_fields
    )
    pooled_only = bool(datum.get("pooled_mining_only", False))
    pool_host = datum.get("pool_host") if isinstance(datum.get("pool_host"), str) else ""
    missing = []
    if not isinstance(payout_address, str) or not payout_address.strip():
        missing.append("Bitcoin payout address")
    if not rpc_configured:
        missing.append("Knots RPC configuration")
    if pooled_only and not pool_host.strip():
        missing.append("DATUM pool host")
    return {
        "configured": not missing,
        "mode": "pooled" if pool_host.strip() or pooled_only else "solo",
        "missing": missing,
    }


@app.get("/knatum-api/datum/status")
async def datum_status():
    """Report DATUM API reachability, saved configuration and fresh block-template availability."""
    configuration = datum_configuration_state()
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            response = await client.get(DATUM_API_URL)
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                raise ValueError("Unexpected DATUM widget response")

            stats = {}
            for item in payload["items"]:
                if isinstance(item, dict) and item.get("title"):
                    stats[str(item["title"])] = {
                        "text": str(item.get("text", "")),
                        "subtext": str(item.get("subtext", "")),
                    }

            job = None
            node_connected = False
            api_root = DATUM_API_URL.rsplit("/", 1)[0]
            try:
                job_response = await client.get(api_root + "/v1/current_stratum_job")
                if job_response.status_code == 200:
                    candidate = job_response.json()
                    if isinstance(candidate, dict) and not candidate.get("error"):
                        block_value = candidate.get("block_value")
                        height = candidate.get("block_height")
                        job = {
                            "height": height,
                            "reward_xbt": (Decimal(str(block_value)) / Decimal(100_000_000)).quantize(Decimal("0.00000001"))
                                if block_value is not None else None,
                            "transactions": candidate.get("tx_count"),
                        }
                        node_connected = height is not None
            except (httpx.HTTPError, ValueError, TypeError):
                pass

        ready = bool(configuration["configured"] and node_connected)
        state = "ready" if ready else (
            "configuration_required" if not configuration["configured"] else "waiting_for_node_template"
        )
        return {
            "online": True,
            "configured": configuration["configured"],
            "missing": configuration["missing"],
            "mode": configuration["mode"],
            "node_connected": node_connected,
            "ready": ready,
            "status": state,
            "stats": stats,
            "job": job,
        }
    except (httpx.HTTPError, ValueError, TypeError):
        return {
            "online": False, "configured": configuration["configured"],
            "missing": configuration["missing"], "mode": configuration["mode"],
            "node_connected": False, "ready": False, "status": "offline",
            "stats": {}, "job": None, "error": "DATUM Gateway API is not reachable",
        }


@app.post("/knatum-api/wallet/scan")
def scan_wallet_rpc(body: WalletScan, request: Request):
    """Match Android's descriptor-wallet import, rescan, and wallet-RPC data flow."""
    same_origin(request)
    xpub = body.account_xpub.strip()
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if not xpub.startswith("xpub") or any(char not in alphabet for char in xpub):
        raise HTTPException(status_code=400, detail="Enter a valid mainnet account xpub; private keys are not accepted.")
    if len(xpub) != 111:
        raise HTTPException(status_code=400, detail="The account xpub length is invalid.")
    fingerprint = body.fingerprint.lower()
    import hashlib
    suffix = hashlib.sha256(xpub.encode()).hexdigest()[:8]
    wallet_name = f"knettermans_watchonly_{fingerprint}_{suffix}"

    chain = rpc("getblockchaininfo")
    if chain.get("chain") != "main":
        raise HTTPException(status_code=400, detail="Knots is not connected to the XBT mainnet.")
    height = int(chain.get("blocks", 0))
    if height < 961640:
        raise HTTPException(status_code=400, detail="Knots is below the XBT BLAKE2b activation height.")
    best_hash = chain.get("bestblockhash")
    best_header = rpc("getblockheader", [best_hash, True])
    if int(best_header.get("header_version", 0)) != 2:
        raise HTTPException(status_code=400, detail="The connected node does not report the expected XBT BLAKE2b header version.")

    loaded = rpc("listwallets")
    if wallet_name not in (loaded or []):
        try:
            rpc("loadwallet", [wallet_name])
        except HTTPException:
            rpc("createwallet", [wallet_name, True, True, "", False, True])

    prune_height = int(chain.get("pruneheight", 0) or 0)
    rescan_start = prune_height if prune_height > 0 else 0
    start_hash = rpc("getblockhash", [rescan_start])
    start_header = rpc("getblockheader", [start_hash, True])
    descriptor_timestamp = int(start_header.get("time", 0)) + 7200

    descriptors = []
    for branch in (0, 1):
        raw = f"wpkh([{fingerprint}/84h/0h/0h]{xpub}/{branch}/*)"
        info = rpc("getdescriptorinfo", [raw])
        descriptors.append(info["descriptor"])
    listed = rpc("listdescriptors", [False], wallet=wallet_name)
    known = {item.get("desc") for item in (listed or {}).get("descriptors", [])}
    requests = []
    if descriptors[0] not in known:
        requests.append({"desc": descriptors[0], "timestamp": descriptor_timestamp,
                         "active": True, "range": [0, 5000], "next_index": 0})
    if descriptors[1] not in known:
        requests.append({"desc": descriptors[1], "timestamp": descriptor_timestamp,
                         "active": True, "internal": True, "range": [0, 5000], "next_index": 0})
    if requests:
        imported = rpc("importdescriptors", [requests], timeout=900, wallet=wallet_name)
        for result in imported or []:
            if not result.get("success"):
                detail = (result.get("error") or {}).get("message", "descriptor import failed")
                raise HTTPException(status_code=502, detail=f"Watch-only descriptor import failed: {detail[:180]}")
            if result.get("warnings"):
                raise HTTPException(status_code=502, detail="Descriptor import warning: " + "; ".join(result["warnings"])[:180])

    wallet_info = rpc("getwalletinfo", wallet=wallet_name)
    if wallet_info.get("private_keys_enabled", True):
        raise HTTPException(status_code=500, detail="Safety check failed: descriptor wallet has private keys enabled.")
    if not wallet_info.get("descriptors", False):
        raise HTTPException(status_code=500, detail="Safety check failed: wallet is not descriptor-based.")
    processed_height = int((wallet_info.get("lastprocessedblock") or {}).get("height", -1))
    # importdescriptors performs the initial timestamp-based rescan itself. On
    # later refreshes, never restart from pruneheight just because the wallet is
    # one or more blocks behind the chain tip: resume immediately after the last
    # block the wallet actually processed, matching Android's one-time scan state.
    incremental_rescan_start = None
    if not requests and processed_height < height:
        incremental_rescan_start = max(rescan_start, processed_height + 1 if processed_height >= 0 else rescan_start)
        if incremental_rescan_start <= height:
            rpc("rescanblockchain", [incremental_rescan_start, height], timeout=900, wallet=wallet_name)

    wallet_info = rpc("getwalletinfo", wallet=wallet_name)
    balances = rpc("getbalances", wallet=wallet_name) or {}
    watch = balances.get("watchonly") or balances.get("mine") or {}
    transactions = rpc("listtransactions", ["*", 1000, 0, True], wallet=wallet_name) or []
    unspents = rpc("listunspent", [0, 9999999, [], True], wallet=wallet_name) or []
    received = rpc("listreceivedbyaddress", [0, False, True], wallet=wallet_name) or []
    since = rpc("listsinceblock", [None, 1, True, False, True], wallet=wallet_name) or {}
    since_transactions = since.get("transactions") or []

    used_addresses = set()
    for collection in (received, since_transactions, unspents):
        for item in collection:
            address = item.get("address")
            if address:
                used_addresses.add(address)

    # Discover addresses in sequential batches and stop at the same 75-address
    # gap limit as Android. The previous browser implementation derived all
    # 10,000 addresses on every refresh, even when the wallet used only index 0.
    used = []
    last = {0: -1, 1: -1}
    address_map = {}
    for branch in (0, 1):
        # Reuse the checksummed descriptor returned by getdescriptorinfo.
        # Knots requires a checksum for deriveaddresses.
        raw = descriptors[branch]
        start = 0
        gap = 0
        while start < 5000 and gap < 75:
            end = min(start + 74, 4999)
            derived = rpc("deriveaddresses", [raw, [start, end]])
            if not isinstance(derived, list) or len(derived) != end - start + 1:
                raise HTTPException(status_code=502, detail="Knots returned an incomplete descriptor address batch.")
            for offset, address in enumerate(derived):
                index = start + offset
                address_map[address] = {"branch": branch, "index": index}
                if address in used_addresses:
                    used.append({"address": address, "branch": branch, "index": index})
                    last[branch] = index
                    gap = 0
                else:
                    gap += 1
                if gap >= 75:
                    break
            start = end + 1
        if gap < 75:
            raise HTTPException(status_code=400, detail="Wallet address use exceeds the current 5000-address scan range.")
    next_receive, next_change = last[0] + 1, last[1] + 1
    if next_receive >= 5000 or next_change >= 5000:
        raise HTTPException(status_code=400, detail="Address discovery reached the imported descriptor range; extend the wallet range before continuing.")

    for item in unspents:
        item["value_sats"] = int(Decimal(str(item.get("amount", 0))) * Decimal(100_000_000))
        address = item.get("address")
        path = address_map.get(address)

        # listunspent includes the exact descriptor for descriptor-wallet outputs.
        # Use that authoritative derivation path when an output falls outside the
        # sequential gap-limit discovery map, then verify it against Knots before
        # trusting it. Never send a sentinel (-1) child index to browser BIP32.
        if path is None:
            output_desc = item.get("desc", "")
            descriptor_prefix = f"wpkh([{fingerprint}/84h/0h/0h]{xpub}/"
            match = re.fullmatch(
                re.escape(descriptor_prefix) + r"([01])/(\d+)\x29(?:#[A-Za-z0-9]{8})?",
                output_desc,
            ) if isinstance(output_desc, str) else None
            if match:
                branch, index = int(match.group(1)), int(match.group(2))
                if 0 <= index < 5000:
                    verified = rpc("deriveaddresses", [descriptors[branch], [index, index]])
                    if isinstance(verified, list) and len(verified) == 1 and verified[0] == address:
                        path = {"branch": branch, "index": index}
                        address_map[address] = path
                        if not any(row["address"] == address for row in used):
                            used.append({"address": address, "branch": branch, "index": index})
                        last[branch] = max(last[branch], index)

        if path is None:
            logger.error(
                "Could not map watch-only UTXO to imported BIP84 account descriptor: "
                "address=%s descriptor_present=%s",
                address or "<missing>", bool(item.get("desc")),
            )
            raise HTTPException(
                status_code=502,
                detail="Knots returned a watch-only UTXO that could not be matched to the imported BIP84 account xpub. Refresh the wallet after checking that the imported xpub is the correct account xpub.",
            )
        item["branch"] = path["branch"]
        item["index"] = path["index"]
        script_pub_key = item.get("scriptPubKey", "")
        # Bitcoin Core/Knots listunspent returns scriptPubKey as a hex string,
        # not the gettxout-style {"hex": ...} object.
        if isinstance(script_pub_key, dict):
            script_pub_key = script_pub_key.get("hex", "")
        item["script_pub_key"] = script_pub_key if isinstance(script_pub_key, str) else ""
        item["height"] = int(item.get("height", 0))
        item["coinbase"] = bool(item.get("generated", False))
        item["spendable"] = bool(item.get("spendable", False))
        item["safe"] = bool(item.get("safe", False))

    # A descriptor path recovered from an unspent output can extend beyond
    # the sequential 75-address gap scan. Keep the next indexes beyond every
    # verified used output so the next receive/change address is never reused.
    next_receive = max(next_receive, last[0] + 1)
    next_change = max(next_change, last[1] + 1)
    if next_receive >= 5000 or next_change >= 5000:
        raise HTTPException(status_code=400, detail="A verified used address reached the imported 5000-address descriptor range.")

    # listtransactions already contains time, blocktime and confirmations.
    # Do not issue one sequential gettransaction RPC for every history row: on
    # a wallet with hundreds/thousands of transactions that creates a long
    # serial HTTP-RPC tail. Android only looks up timestamps missing from UTXOs.
    tx_times = {}
    for item in transactions:
        txid = item.get("txid")
        if not txid:
            continue
        tx_times[txid] = {
            "time": int(item.get("time", item.get("timereceived", 0))),
            "blocktime": int(item.get("blocktime", item.get("time", item.get("timereceived", 0)))),
            "confirmations": int(item.get("confirmations", 0)),
        }
    missing_utxo_txids = {
        item.get("txid") for item in unspents
        if item.get("txid") and item.get("txid") not in tx_times
    }
    for txid in missing_utxo_txids:
        try:
            tx = rpc("gettransaction", [txid, True, True], wallet=wallet_name)
            tx_times[txid] = {
                "time": int(tx.get("time", tx.get("timereceived", 0))),
                "blocktime": int(tx.get("blocktime", tx.get("time", 0))),
                "confirmations": int(tx.get("confirmations", 0)),
            }
        except HTTPException:
            continue
    for item in transactions:
        meta = tx_times.get(item.get("txid"), {})
        item["time"] = meta.get("time", item.get("time", item.get("timereceived", 0)))
        item["blocktime"] = meta.get("blocktime", item.get("blocktime", item.get("time", 0)))
        item["confirmations"] = meta.get("confirmations", item.get("confirmations", 0))

    # Keep the ranged, checksummed descriptor and provide the single-index range.
    next_address = rpc("deriveaddresses", [descriptors[0], [next_receive, next_receive]])[0]
    return {
        "wallet_name": wallet_name, "height": height, "bestblock": best_hash,
        "prune_height": prune_height, "rescan_start": rescan_start,
        "next_receive_index": next_receive, "next_change_index": next_change,
        "used_addresses": used, "generated_receive_address": next_address,
        "balances": {"confirmed": watch.get("trusted", "0"), "pending": watch.get("untrusted_pending", "0"),
                     "immature": watch.get("immature", "0")},
        "transactions": transactions, "unspents": unspents, "transaction_times": tx_times,
        "wallet_info": wallet_info, "incremental_rescan_start": incremental_rescan_start, "history_available": True, "history_count": len(transactions),
    }

@app.post("/knatum-api/wallet/unlock")
def unlock_wallet_utxos(body: WalletUnlockRequest, request: Request):
    """Release every UTXO reservation held by this watch-only wallet."""
    same_origin(request)
    xpub = body.account_xpub.strip()
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if not xpub.startswith("xpub") or len(xpub) != 111 or any(char not in alphabet for char in xpub):
        raise HTTPException(status_code=400, detail="A valid public mainnet account xpub is required.")
    import hashlib
    wallet_name = f"knettermans_watchonly_{body.fingerprint.lower()}_{hashlib.sha256(xpub.encode()).hexdigest()[:8]}"
    if wallet_name not in (rpc("listwallets") or []):
        raise HTTPException(status_code=409, detail="Scan and load this watch-only wallet before unlocking its reserved outputs.")
    unlocked = rpc("lockunspent", [True], wallet=wallet_name)
    if unlocked is not True:
        raise HTTPException(status_code=502, detail="Knots did not confirm that reserved wallet outputs were unlocked.")
    return {"wallet_name": wallet_name, "unlocked": True}


@app.post("/knatum-api/wallet/create-psbt")
def create_wallet_psbt(body: WalletPsbtRequest, request: Request):
    """Create and fund a watch-only PSBT using Knots wallet RPC only."""
    same_origin(request)
    xpub = body.account_xpub.strip()
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if not xpub.startswith("xpub") or len(xpub) != 111 or any(char not in alphabet for char in xpub):
        raise HTTPException(status_code=400, detail="A valid public mainnet account xpub is required.")
    if body.amount_mode == "total" and body.total_spend_sats is None:
        raise HTTPException(status_code=400, detail="A total wallet spend amount is required.")
    fingerprint = body.fingerprint.lower()
    import hashlib
    wallet_name = f"knettermans_watchonly_{fingerprint}_{hashlib.sha256(xpub.encode()).hexdigest()[:8]}"
    if wallet_name not in (rpc("listwallets") or []):
        raise HTTPException(status_code=409, detail="Scan and load this watch-only wallet before creating a transaction.")
    selected, seen = [], set()
    for item in body.selected_outpoints:
        txid, vout = str(item.get("txid", "")).lower(), item.get("vout")
        if not re.fullmatch(r"[0-9a-f]{64}", txid) or not isinstance(vout, int) or vout < 0:
            raise HTTPException(status_code=400, detail="A selected UTXO outpoint is invalid.")
        if (txid, vout) in seen:
            raise HTTPException(status_code=400, detail="A UTXO was selected more than once.")
        seen.add((txid, vout)); selected.append({"txid": txid, "vout": vout})
    desc = rpc("getdescriptorinfo", [f"wpkh([{fingerprint}/84h/0h/0h]{xpub}/1/*)"])
    change_descriptor = str((desc or {}).get("descriptor", ""))
    if not change_descriptor:
        raise HTTPException(status_code=502, detail="Knots did not return a checksummed change descriptor.")
    change_address = rpc("deriveaddresses", [change_descriptor, [body.change_index, body.change_index]])[0]
    if not rpc("getaddressinfo", [change_address], wallet=wallet_name).get("ismine"):
        raise HTTPException(status_code=409, detail="Knots does not recognize the next change address. Rescan the wallet first.")
    amount_sats, fee_rate = int(body.amount_sats), body.fee_rate_sat_vb
    rough_vsize = max(1, 10 + 68 * len(selected) + 62)
    if body.amount_mode == "total":
        estimated_fee = int(fee_rate * rough_vsize + Decimal("0.999999"))
        amount_sats = int(body.total_spend_sats) - estimated_fee
        if amount_sats <= 0:
            raise HTTPException(status_code=400, detail="The total spend must be greater than the estimated network fee.")

    def fund(destination_sats: int, lock: bool):
        amount_btc = (Decimal(destination_sats) / Decimal(100_000_000)).quantize(Decimal("0.00000001"))
        options = {"add_inputs": len(selected) == 0, "includeWatching": True, "minconf": 1, "lockUnspents": lock,
                   "fee_rate": float(fee_rate), "changeAddress": change_address, "replaceable": True}
        result = rpc("walletcreatefundedpsbt", [selected, {body.destination: float(amount_btc)}, 0, options, True],
                     timeout=120, wallet=wallet_name)
        if not isinstance(result, dict) or not result.get("psbt"):
            raise HTTPException(status_code=502, detail="Knots did not return a funded PSBT.")
        return result

    # Preserve the established sat/vB flow for recipient-amount sends. Total
    # spend mode repeats funding only to account for Knots' actual calculated fee.
    if body.amount_mode == "recipient":
        created = fund(amount_sats, True)
    else:
        for _ in range(4):
            probe = fund(amount_sats, False)
            actual_fee = int(Decimal(str(probe.get("fee", 0))) * Decimal(100_000_000) + Decimal("0.5"))
            next_amount = int(body.total_spend_sats) - actual_fee
            if next_amount <= 0:
                raise HTTPException(status_code=400, detail="The requested total spend is not enough to cover the fee.")
            if next_amount == amount_sats:
                break
            amount_sats = next_amount
        created = fund(amount_sats, True)

    processed = rpc("walletprocesspsbt", [created["psbt"], False, "ALL", True, False],
                    timeout=120, wallet=wallet_name)
    if not isinstance(processed, dict) or not processed.get("psbt"):
        rpc("lockunspent", [True, selected], wallet=wallet_name)
        raise HTTPException(status_code=502, detail="Knots could not attach watch-only PSBT metadata.")
    actual_fee = int(Decimal(str(created.get("fee", 0))) * Decimal(100_000_000) + Decimal("0.5"))
    return {"wallet_name": wallet_name, "psbt": processed["psbt"], "fee_sats": actual_fee,
            "fee_rate_sat_vb": str(fee_rate), "changepos": int(created.get("changepos", -1)),
            "change_address": change_address, "change_index": body.change_index,
            "input_count": len(selected), "locked": True, "recipient_amount_sats": amount_sats,
            "total_spend_sats": amount_sats + actual_fee}


@app.post("/knatum-api/node/finalize")
def finalize_psbt(body: FinalizeRequest, request: Request):
    same_origin(request)
    result = rpc("finalizepsbt", [body.psbt, True])
    if not result or not result.get("complete") or not result.get("hex"):
        raise HTTPException(status_code=400, detail="Knots could not finalize every PSBT input")
    raw_hex = result["hex"]
    tx = rpc("decoderawtransaction", [raw_hex])
    checks = rpc("testmempoolaccept", [[raw_hex]])
    check = checks[0] if checks else {}
    return {"raw_tx_hex": raw_hex, "txid": tx.get("txid"), "vsize": tx.get("vsize"),
            "allowed": bool(check.get("allowed")), "reject_reason": check.get("reject-reason"),
            "fee_btc": (check.get("fees") or {}).get("base")}


@app.post("/knatum-api/node/broadcast")
def broadcast_tx(body: BroadcastRequest, request: Request):
    same_origin(request)
    if not body.confirmed:
        raise HTTPException(status_code=400, detail="Explicit broadcast confirmation is required")
    tx = rpc("decoderawtransaction", [body.raw_tx_hex.lower()])
    if tx.get("txid", "").lower() != body.txid.lower():
        raise HTTPException(status_code=400, detail="Transaction ID does not match the reviewed transaction")
    accepted = rpc("sendrawtransaction", [body.raw_tx_hex.lower()])
    if accepted.lower() != body.txid.lower():
        raise HTTPException(status_code=502, detail="Knots returned a different transaction ID")
    return {"txid": accepted}

@app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def knots_dashboard_proxy(path: str, request: Request):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        same_origin(request)
    return await reverse_proxy(request, KNOTS_DASHBOARD_URL, "", path)


