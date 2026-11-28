"""req-regscale-emitter and -configuration: the declarations core checks at registration."""

import pytest

from tap_cares.run_configuration import assert_config_schema, form_safe_violations, load_package_schema

from tap_plugin.regscale.emitters.trust_center_vdr import TrustCenterVdrEmitter


def test_config_schema_valid():  # req-regscale-configuration-1
    assert_config_schema(TrustCenterVdrEmitter)
    assert form_safe_violations(TrustCenterVdrEmitter.CONFIG_SCHEMA) == []


def test_no_overlap_declared_in_own_body():  # req-regscale-emitter-2
    body = vars(TrustCenterVdrEmitter)
    assert body["OVERLAP_WITHIN_CONFIGURATION"] is False and body["OVERLAP_ACROSS_CONFIGURATIONS"] is False


def test_all_settings_required():  # req-regscale-configuration-2
    schema = TrustCenterVdrEmitter.CONFIG_SCHEMA
    assert set(schema["required"]) == set(schema["properties"]) and len(schema["required"]) == 5
    assert "default" not in str(schema)


def test_secret_schema_resolves():  # req-regscale-credential-1
    schema = load_package_schema(TrustCenterVdrEmitter.SECRET_SCHEMA)
    assert schema["required"] == ["api_key", "base_url"] and schema["additionalProperties"] is False


@pytest.mark.django_db
def test_registered():  # req-regscale-emitter-1
    from tap_cares.registry import get_emitter

    assert get_emitter("regscale:trust_center_vdr") is TrustCenterVdrEmitter
