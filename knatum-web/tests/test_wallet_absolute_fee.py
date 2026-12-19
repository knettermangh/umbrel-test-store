from fastapi.testclient import TestClient

from app import main


def _request_payload(absolute_fee_sats):
    return {
        "account_xpub": "xpub" + "1" * 107,
        "fingerprint": "deadbeef",
        "destination": "bc1qrecipient0000000000000000000000000000000",
        "amount_sats": 100000,
        "fee_rate_sat_vb": "2",
        "fee_mode": "absolute",
        "absolute_fee_sats": absolute_fee_sats,
        "change_index": 7,
        "selected_outpoints": [],
    }


def _install_rpc(monkeypatch, fees):
    calls = []
    fee_results = iter(fees)

    def fake_rpc(method, params=None, timeout=None, wallet=None):
        calls.append((method, params, timeout, wallet))
        if method == "listwallets":
            return ["knettermans_watchonly_deadbeef_" + __import__("hashlib").sha256(
                ("xpub" + "1" * 107).encode()
            ).hexdigest()[:8]]
        if method == "getdescriptorinfo":
            return {"descriptor": "wpkh([deadbeef/84h/0h/0h]xpub" + "1" * 107 + "/1/*)#12345678"}
        if method == "deriveaddresses":
            assert params[1] == [7, 7]
            return ["bc1qchange0007"]
        if method == "getaddressinfo":
            return {"ismine": True}
        if method == "getnetworkinfo":
            return {"relayfee": 0.00001}  # 1 sat/vB
        if method == "walletcreatefundedpsbt":
            fee = next(fee_results)
            return {"psbt": "unsigned-psbt", "fee": fee / 100_000_000, "changepos": 1}
        if method == "analyzepsbt":
            return {"estimated_vsize": 120}
        if method == "walletprocesspsbt":
            return {"psbt": "processed-psbt", "complete": False}
        raise AssertionError(f"Unexpected RPC method: {method}")

    monkeypatch.setattr(main, "rpc", fake_rpc)
    return calls


def test_absolute_fee_below_knots_minimum_relay_fee_is_rejected_clearly(monkeypatch):
    calls = _install_rpc(monkeypatch, [120])
    client = TestClient(main.app)

    response = client.post(
        "/knatum-api/wallet/create-psbt",
        json=_request_payload(100),
        headers={"Origin": "http://testserver"},
    )

    assert response.status_code == 400
    assert "below Knots' minimum relay fee (120 sats for this 120 vB transaction)" in response.json()["detail"]
    assert [call[0] for call in calls].count("walletcreatefundedpsbt") == 1
    assert "walletprocesspsbt" not in [call[0] for call in calls]


def test_absolute_fee_uses_knots_psbt_vsize_and_reaches_requested_fee(monkeypatch):
    calls = _install_rpc(monkeypatch, [120, 240, 240])
    client = TestClient(main.app)

    response = client.post(
        "/knatum-api/wallet/create-psbt",
        json=_request_payload(240),
        headers={"Origin": "http://testserver"},
    )

    assert response.status_code == 200, response.text
    assert response.json()["fee_sats"] == 240
    assert response.json()["requested_absolute_fee_sats"] == 240
    funded = [call for call in calls if call[0] == "walletcreatefundedpsbt"]
    assert len(funded) == 3  # probe at relay floor, refined probe, final locked PSBT
    assert funded[-1][1][3]["fee_rate"] == 2
    assert "analyzepsbt" in [call[0] for call in calls]
