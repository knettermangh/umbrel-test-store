from app.main import rewrite_datum_pool_profiles


def pool_config_page():
    return """<!doctype html><html><head></head><body><form action="/config" method="post">
<div class="flex-row"><label for="datum_pool_host">Pool Host:</label><input name="datum_pool_host" id="datum_pool_host"></div>
<div class="flex-row"><label for="datum_pool_port">Pool Port:</label><input name="datum_pool_port" id="datum_pool_port"></div>
<div class="flex-row"><label for="datum_pool_pubkey">Pool Public Key:</label><input name="datum_pool_pubkey" id="datum_pool_pubkey"></div>
</form></body></html>"""


def test_pool_profiles_are_inserted_before_native_pool_fields():
    result = rewrite_datum_pool_profiles(pool_config_page())
    assert result.count('id="knatum-datum-pool-profiles"') == 1
    assert result.index('id="knatum-datum-pool-profiles"') < result.index('id="datum_pool_host"')
    assert 'id="knatum-pool-profile-select"' in result
    assert 'id="knatum-pool-profile-name"' in result
    assert 'id="knatum-save-pool-profile"' in result
    assert 'id="knatum-delete-pool-profile"' in result
    assert 'datum_pool_pubkey' in result


def test_pool_profile_injection_is_idempotent():
    once = rewrite_datum_pool_profiles(pool_config_page())
    assert rewrite_datum_pool_profiles(once) == once


def test_pool_profiles_are_not_added_when_native_pool_fields_are_missing():
    page = pool_config_page().replace('name="datum_pool_pubkey" id="datum_pool_pubkey"', 'name="other" id="other"')
    assert rewrite_datum_pool_profiles(page) == page
