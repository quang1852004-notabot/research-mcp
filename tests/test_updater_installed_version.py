"""Regression tests for the fork's read-only release policy.

These replace tests for the deliberately removed in-process installer.
No test contacts a registry or invokes a package manager.
"""
from unittest.mock import Mock

import pytest

from zotero_mcp import updater


@pytest.mark.parametrize("kwargs", [
    {},
    {"force": True},
    {"method": "pip"},
    {"method": "uv"},
    {"method": "conda"},
    {"method": "pipx"},
    {"check_only": True, "force": True},
    {"check_only": True, "method": "uv"},
])
def test_installation_is_refused_before_network_or_backup(monkeypatch, kwargs):
    def unexpected(*args, **kwargs):
        pytest.fail("blocked update attempted network or filesystem operation")

    monkeypatch.setattr(updater, "get_latest_version", unexpected)
    monkeypatch.setattr(updater, "backup_configurations", unexpected)
    monkeypatch.setattr(updater, "restore_configurations", unexpected)
    monkeypatch.setattr(updater, "get_current_version", lambda: "0.18.0")
    result = updater.update_zotero_mcp(**kwargs)
    assert not result["success"]
    assert not result["installation_allowed"]
    assert result["installed_version"] == "0.18.0"
    assert "disabled" in result["message"]


@pytest.mark.parametrize("method", ["pip", "uv", "pipx", "conda", "unknown"])
@pytest.mark.parametrize("force", [False, True])
def test_legacy_installer_cannot_install(method, force):
    success, message = updater.update_via_method(method, force)
    assert not success
    assert "disabled" in message


@pytest.fixture
def fake_release_session(monkeypatch):
    session = Mock()
    session.__enter__ = Mock(return_value=session)
    session.__exit__ = Mock(return_value=False)
    response = session.get.return_value
    response.status_code = 200
    response.json.return_value = {
        "tag_name": "v0.19.0", "draft": False, "prerelease": False,
        "assets": [{"browser_download_url": "https://example.invalid/never.exe"}],
    }
    factory = Mock(return_value=session)
    monkeypatch.setattr(updater.requests, "Session", factory)
    return session, response


def test_check_reads_only_fork_metadata(fake_release_session, monkeypatch):
    session, _ = fake_release_session
    monkeypatch.setattr(updater, "get_current_version", lambda: "0.18.0")
    monkeypatch.setattr(updater, "update_via_method", Mock(side_effect=AssertionError))
    monkeypatch.setattr(updater, "backup_configurations", Mock(side_effect=AssertionError))
    result = updater.update_zotero_mcp(check_only=True)
    assert result["success"] and result["needs_update"]
    assert result["latest_version"] == "0.19.0"
    assert result["installed_version"] == "0.18.0"
    assert not result["installation_allowed"]
    assert "not been security-verified" in result["message"]
    session.get.assert_called_once_with(
        "https://api.github.com/repos/quang1852004-notabot/research-mcp/releases/latest",
        headers={"Accept": "application/vnd.github+json"},
        timeout=(5, 10), allow_redirects=False,
    )
    assert session.trust_env is False


@pytest.mark.parametrize("status", [301, 302, 403, 404, 429, 500])
def test_unavailable_or_redirect_never_falls_back(fake_release_session, status):
    session, response = fake_release_session
    response.status_code = status
    assert updater.get_latest_version() is None
    assert session.get.call_count == 1
    response.json.assert_not_called()


@pytest.mark.parametrize("tag", ["v0.18.1", "0.18.2", "latest", "main", "v01.2.3", "v0.19.0rc1", "", None, {}, "v1.2.3\n"])
def test_reject_withdrawn_or_invalid_versions(fake_release_session, tag):
    _, response = fake_release_session
    response.json.return_value["tag_name"] = tag
    assert updater.get_latest_version() is None


@pytest.mark.parametrize("field", ["draft", "prerelease"])
def test_reject_unpublished_release(fake_release_session, field):
    _, response = fake_release_session
    response.json.return_value[field] = True
    assert updater.get_latest_version() is None


def test_network_failure_is_safe(fake_release_session):
    session, _ = fake_release_session
    session.get.side_effect = OSError("network unavailable")
    assert updater.get_latest_version() is None
    assert session.get.call_count == 1


def test_invalid_response_is_safe(fake_release_session):
    _, response = fake_release_session
    response.json.return_value = []
    assert updater.get_latest_version() is None


def test_no_release_reports_unavailable(monkeypatch):
    monkeypatch.setattr(updater, "get_current_version", lambda: "0.18.0")
    monkeypatch.setattr(updater, "get_latest_version", lambda: None)
    result = updater.update_zotero_mcp(check_only=True)
    assert not result["success"] and not result["needs_update"]
    assert "No eligible fork release" in result["message"]


def test_withdrawn_release_blocked_even_with_substituted_provider(monkeypatch):
    monkeypatch.setattr(updater, "get_current_version", lambda: "0.18.0")
    monkeypatch.setattr(updater, "get_latest_version", lambda: "0.18.1")
    result = updater.update_zotero_mcp(check_only=True)
    assert not result["success"] and not result["needs_update"]
