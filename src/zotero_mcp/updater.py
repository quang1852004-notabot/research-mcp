"""Read-only release checking for the research-mcp fork.

A release registry is not a trust anchor: a compromised publisher can submit
malicious code through an otherwise legitimate release. This module deliberately
does not download, install or execute software. Deploy reviewed commits through
a separate, explicitly approved installation process.
"""

import json
import logging
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError:
    requests = None

logger = logging.getLogger(__name__)

RELEASES_URL = "https://github.com/quang1852004-notabot/research-mcp/releases"
RELEASE_API = "https://api.github.com/repos/quang1852004-notabot/research-mcp/releases/latest"
# Reserve the upstream version numbers withdrawn during the 2026 compromise.
WITHDRAWN_VERSIONS = frozenset({"0.18.1", "0.18.2"})
_RELEASE_TAG = re.compile(r"v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
INSTALL_DISABLED = (
    "In-process software installation is disabled for research-mcp. "
    "Use 'zotero-mcp update --check-only' to inspect release metadata, "
    "then review and install an approved fork commit separately. "
    "No software or configuration was changed."
)


def get_current_version() -> str | None:
    """Report the running version without launching a second interpreter."""
    try:
        from zotero_mcp._version import __version__
        return __version__
    except ImportError:
        return None


def get_latest_version() -> str | None:
    """Read the fork's public stable-release metadata; never follow redirects.

    This is informational only. Neither the tag nor HTTPS proves that a
    release is trustworthy. A missing, withdrawn or malformed release is
    reported as unavailable, and never falls back to upstream or PyPI.
    """
    if requests is None:
        logger.warning("requests unavailable; release check skipped")
        return None
    try:
        with requests.Session() as session:
            # Do not use netrc credentials or environment-provided proxies.
            # An explicit manual check is available for proxy-only networks.
            session.trust_env = False
            response = session.get(
                RELEASE_API,
                headers={"Accept": "application/vnd.github+json"},
                timeout=(5, 10),
                allow_redirects=False,
            )
            if response.status_code != 200:
                logger.info("Fork release metadata unavailable (HTTP %s)", response.status_code)
                return None
            data = response.json()
        if not isinstance(data, dict) or data.get("draft") is not False or data.get("prerelease") is not False:
            return None
        tag = data.get("tag_name")
        if not isinstance(tag, str) or len(tag) > 64 or not _RELEASE_TAG.fullmatch(tag):
            return None
        version = tag.removeprefix("v")
        if version in WITHDRAWN_VERSIONS:
            logger.warning("Ignoring a version withdrawn for security reasons")
            return None
        return version
    except Exception:
        logger.warning("Could not query fork release metadata")
        return None



def _normalize_version(version: str) -> str:
    """Strip whitespace and a leading 'v' from a version string."""
    return version.strip().lstrip("v").strip()


def is_newer_version(current: str, latest: str) -> bool:
    """Return True only if ``latest`` is strictly newer than ``current``.

    A plain ``current != latest`` check treats "ahead of PyPI" as "needs
    update", so anyone on a git/dev install is told an update is available and
    ``zotero-mcp update`` silently downgrades them to the last release. Compare
    ordering instead, so being ahead reports as up to date.

    ``packaging`` is not a declared dependency (it is merely present in most
    environments as a transitive one), so fall back to a numeric-tuple compare
    when it is missing. The fallback stops at the first non-numeric component,
    which is enough to order plain X.Y.Z releases.
    """
    current_norm = _normalize_version(current)
    latest_norm = _normalize_version(latest)

    try:
        from packaging.version import Version

        return Version(latest_norm) > Version(current_norm)
    except Exception:
        def as_tuple(value: str) -> tuple[int, ...]:
            parts: list[int] = []
            for component in value.split("."):
                try:
                    parts.append(int(component))
                except ValueError:
                    break
            return tuple(parts)

        return as_tuple(latest_norm) > as_tuple(current_norm)


def _chroma_dir() -> Path:
    """The index directory the server uses: ``semantic_search.persist_directory`` or the default (#617)."""
    from zotero_mcp.config import resolve_chroma_dir

    configured = None
    try:
        cfg = json.loads((Path.home() / ".config" / "zotero-mcp" / "config.json").read_text())
        configured = cfg.get("semantic_search", {}).get("persist_directory")
    except (OSError, ValueError, AttributeError):
        pass
    return resolve_chroma_dir(configured)


def backup_configurations() -> Path:
    """
    Backup current configurations before update.

    Returns:
        Path to backup directory
    """
    backup_dir = Path(tempfile.mkdtemp(prefix="zotero_mcp_backup_"))

    # Backup Claude Desktop configs (all known build locations, issue #392)
    from zotero_mcp.setup_helper import claude_config_candidates

    for config_path in claude_config_candidates():
        if config_path.exists():
            try:
                backup_path = backup_dir / "claude_desktop_config.json"
                shutil.copy2(config_path, backup_path)
                print(f"Backed up Claude Desktop config from: {config_path}")
                break
            except Exception as e:
                logger.warning(f"Could not backup Claude config from {config_path}: {e}")

    # Backup semantic search config
    semantic_config_path = Path.home() / ".config" / "zotero-mcp" / "config.json"
    if semantic_config_path.exists():
        try:
            backup_semantic_path = backup_dir / "semantic_config.json"
            shutil.copy2(semantic_config_path, backup_semantic_path)
            print("Backed up semantic search config")
        except Exception as e:
            logger.warning(f"Could not backup semantic search config: {e}")

    # Backup ChromaDB database (if exists)
    chroma_db_path = _chroma_dir()
    if chroma_db_path.exists():
        try:
            backup_chroma_path = backup_dir / "chroma_db"
            shutil.copytree(chroma_db_path, backup_chroma_path)
            print("Backed up ChromaDB database")
        except Exception as e:
            logger.warning(f"Could not backup ChromaDB database: {e}")

    return backup_dir


def restore_configurations(backup_dir: Path) -> bool:
    """
    Restore configurations from backup.

    Args:
        backup_dir: Path to backup directory

    Returns:
        True if restore was successful
    """
    success = True

    # Restore Claude Desktop config
    claude_backup = backup_dir / "claude_desktop_config.json"
    if claude_backup.exists():
        # Find the current Claude config location
        from zotero_mcp.setup_helper import find_claude_config

        try:
            current_config_path = find_claude_config(verbose=True)
            if current_config_path:
                shutil.copy2(claude_backup, current_config_path)
                print(f"Restored Claude Desktop config to: {current_config_path}")
        except Exception as e:
            logger.error(f"Could not restore Claude Desktop config: {e}")
            success = False

    # Restore semantic search config
    semantic_backup = backup_dir / "semantic_config.json"
    if semantic_backup.exists():
        try:
            semantic_config_path = Path.home() / ".config" / "zotero-mcp" / "config.json"
            from zotero_mcp.utils import ensure_private_dir
            ensure_private_dir(semantic_config_path.parent)
            shutil.copy2(semantic_backup, semantic_config_path)
            print("Restored semantic search config")
        except Exception as e:
            logger.error(f"Could not restore semantic search config: {e}")
            success = False

    # Restore ChromaDB database, only if it went missing. A package update
    # never writes to the index, and replacing it means deleting it first: a
    # partial backup (disk full, an unreadable file) then loses data, and
    # persist_directory may share its folder with other files. A running
    # server's open database also rejects writes afterwards on POSIX, and on
    # Windows its file locks can leave the delete incomplete.
    chroma_backup = backup_dir / "chroma_db"
    if chroma_backup.exists():
        try:
            chroma_db_path = _chroma_dir()
            if not chroma_db_path.exists():
                shutil.copytree(chroma_backup, chroma_db_path)
                print("Restored ChromaDB database")
        except Exception as e:
            logger.error(f"Could not restore ChromaDB database: {e}")
            success = False

    return success

def update_via_method(method: str, force: bool = False) -> tuple[bool, str]:
    """Compatibility entry point: refuse every in-process installation."""
    return False, INSTALL_DISABLED


def update_zotero_mcp(
    check_only: bool = False,
    force: bool = False,
    method: str | None = None,
) -> dict[str, Any]:
    """Check release metadata only when explicitly requested.

    Preserve the CLI result fields. No flag (including --force or --method)
    can enable installation, run package managers, or alter local data.
    """
    current = get_current_version()
    result: dict[str, Any] = {
        "success": False,
        "current_version": current,
        "latest_version": None,
        "installed_version": current,
        "method": None,
        "message": INSTALL_DISABLED,
        "needs_update": False,
        "source": RELEASES_URL,
        "installation_allowed": False,
    }
    if not check_only or force or method is not None:
        return result
    if not current:
        result["message"] = "Could not determine current version; no changes made."
        return result
    latest = get_latest_version()
    result["latest_version"] = latest
    if not latest:
        result["message"] = (
            "No eligible fork release found, or release metadata unavailable. "
            f"Check {RELEASES_URL} manually. No changes made."
        )
        return result
    if _normalize_version(latest) in WITHDRAWN_VERSIONS:
        result["message"] = "Release withdrawn for security reasons; no changes made."
        return result
    result["success"] = True
    if is_newer_version(current, latest):
        result["needs_update"] = True
        result["message"] = (
            f"Update available: {current} → {latest}. "
            "Version comparison only; release has not been security-verified. "
            "Review the fork release before installing separately."
        )
    elif is_newer_version(latest, current):
        result["message"] = f"Installed version {current} is ahead of fork release {latest}; no changes made."
    else:
        result["message"] = f"Version {current} matches the latest fork release; no changes made."
    return result
