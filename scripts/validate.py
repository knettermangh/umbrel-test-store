#!/usr/bin/env python3
"""Validate the Knettermans Umbrel store layout and release image references."""
# Keep this validator aligned with the current Knatum test-store release.
from pathlib import Path
import json
import os
import yaml

root = Path(__file__).resolve().parents[1]
repository = os.environ.get("GITHUB_REPOSITORY", "knettermangh/umbrel").strip("/")
owner, repo_name = repository.split("/", 1)
assert repository.lower() in ("knettermangh/umbrel", "knettermangh/umbrel-test-store"), repository
owner = owner.lower()
raw = f"https://raw.githubusercontent.com/{owner}/umbrel/main/"
store = yaml.safe_load((root / "umbrel-app-store.yml").read_text())
assert store["id"] == "knettermans"

app_ids = ("knettermans-knots", "knettermans-datum", "knettermans-knatum")
manifests = {}
composes = {}
for app_id in app_ids:
    folder = root / app_id
    manifest = yaml.safe_load((folder / "umbrel-app.yml").read_text())
    compose = yaml.safe_load((folder / "docker-compose.yml").read_text())
    assert manifest["id"] == app_id, (app_id, manifest.get("id"))
    assert manifest["id"].startswith(store["id"] + "-")
    assert compose.get("services")
    assert folder.parent == root
    for field in ("website", "repo", "support", "submission"):
        value = manifest.get(field, "")
        if value:
            assert f"github.com/{owner}/umbrel" in value, (app_id, field, value)
    manifests[app_id] = manifest
    composes[app_id] = compose

knots = manifests["knettermans-knots"]
datum = manifests["knettermans-datum"]
knatum = manifests["knettermans-knatum"]
assert knots["version"] == "29.5.1.1" and knots["port"] == 7154
assert datum["version"] == "1.1.3.1" and datum["port"] == 7159
assert knatum["version"] == "0.1.49" and knatum["port"] == 8080
assert datum["dependencies"] == ["knettermans-knots"]
assert knots["icon"] == raw + "Knots%20Pictogram%20.jpg"
assert datum["icon"] == raw + "Datum%20Pictogram.jpg"
assert knatum["icon"] == knots["icon"]
assert knatum["gallery"][0] == knots["icon"]
assert knatum["gallery"][1] == datum["icon"]

for app_id, image_name in (
    ("knettermans-knots", "knettermans-knots"),
    ("knettermans-datum", "knettermans-datum"),
):
    service = "app" if app_id == "knettermans-knots" else "gateway"
    expected = f"ghcr.io/{owner}/{image_name}:{manifests[app_id]['version']}"
    assert composes[app_id]["services"][service]["image"] == expected

services = composes["knettermans-knatum"]["services"]
assert services["web"]["image"] == f"ghcr.io/{owner}/knatum:{knatum['version']}"
assert services["app"]["image"].startswith(f"ghcr.io/{owner}/knatum-knots:")
assert services["datum"]["image"].startswith(f"ghcr.io/{owner}/knettermans-datum:")
assert {"app_proxy", "web", "app", "datum", "tor", "i2pd_daemon"} <= set(services)
assert knatum["dependencies"] in ([], None)
assert "APP_KNATUM_KNOTS_DATA_DIR" in str(services["web"]["volumes"])
assert "${APP_DATA_DIR}/data/knots:/data" in str(services["app"]["volumes"])
assert "${APP_DATA_DIR}/data/datum/settings/:/app/conf/" in str(services["datum"]["volumes"])

kexports = (root / "knettermans-knots/exports.sh").read_text()
torrc = (root / "knettermans-knots/torrc.template").read_text()
assert "APP_KNETTERMANS_KNOTS_P2P_PORT" in torrc
assert "APP_KNETTERMANS_KNOTS_RPC_PORT" in torrc
assert 'APP_KNETTERMANS_KNOTS_P2P_PORT="18446"' in kexports
assert 'APP_KNETTERMANS_KNOTS_RPC_PORT="18447"' in kexports
assert 'APP_KNETTERMANS_KNOTS_P2P_WHITEBIND_PORT="18448"' in kexports
assert "23338:23338" in (root / "knettermans-datum/docker-compose.yml").read_text()
cfg = json.loads((root / "knettermans-datum/data/settings/datum_gateway_config.json").read_text())
assert cfg["stratum"]["listen_port"] == 23338
assert "KNETTERMANS_MAX_HASHRATE_TH_SEC 100.0" in (root / "scripts/patch_datum_source.py").read_text()
for asset in ("Knots Pictogram .jpg", "Datum Pictogram.jpg"):
    assert (root / asset).is_file(), asset
print("Validated all three Store manifests, service topology, app dependencies, pictograms and GHCR image references.")
