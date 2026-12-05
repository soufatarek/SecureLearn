import pytest

from apps.rbac import catalogue


def test_validate_catalogue_rejects_role_mismatch(monkeypatch):
    monkeypatch.setattr(catalogue, "ROLE_ALLOWED_SCOPES", {**catalogue.ROLE_ALLOWED_SCOPES, "EXTRA": {"UNIVERSITY"}})
    with pytest.raises(ValueError, match="same roles"):
        catalogue.validate_catalogue()
