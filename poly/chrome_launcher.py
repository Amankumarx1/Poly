"""
Local Multi-Browser Profile Discovery and 1-Click Launcher for Windows/Desktop.
Detects installed desktop browsers (Chrome, Microsoft Edge, Brave, Vivaldi, Opera, Chromium, Firefox),
discovers their local user profiles cleanly, and launches any selected browser profile directly to https://claude.ai
without shell invocation.
"""

import configparser
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

from poly import db

logger = logging.getLogger("claude_chat.chrome_launcher")

ALLOWED_LAUNCH_URL_PREFIX = "https://claude.ai"
SAFE_DIR_PATTERN = re.compile(r"^[A-Za-z0-9 _\-.]{1,64}$")

BROWSER_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "chrome",
        "name": "Google Chrome",
        "kind": "chromium",
        "supports_extension": True,
        "exe_paths": [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
        ],
        "which_names": ("chrome", "google-chrome", "google-chrome-stable"),
        "user_data_dir": r"%LOCALAPPDATA%\Google\Chrome\User Data",
    },
    {
        "id": "edge",
        "name": "Microsoft Edge",
        "kind": "chromium",
        "supports_extension": True,
        "exe_paths": [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe",
        ],
        "which_names": ("msedge", "microsoft-edge"),
        "user_data_dir": r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
    },
    {
        "id": "brave",
        "name": "Brave",
        "kind": "chromium",
        "supports_extension": True,
        "exe_paths": [
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ],
        "which_names": ("brave", "brave-browser"),
        "user_data_dir": r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data",
    },
    {
        "id": "vivaldi",
        "name": "Vivaldi",
        "kind": "chromium",
        "supports_extension": True,
        "exe_paths": [
            r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe",
            r"C:\Program Files\Vivaldi\Application\vivaldi.exe",
        ],
        "which_names": ("vivaldi",),
        "user_data_dir": r"%LOCALAPPDATA%\Vivaldi\User Data",
    },
    {
        "id": "opera",
        "name": "Opera",
        "kind": "chromium",
        "supports_extension": True,
        "exe_paths": [
            r"%LOCALAPPDATA%\Programs\Opera\opera.exe",
            r"%LOCALAPPDATA%\Programs\Opera GX\opera.exe",
            r"C:\Program Files\Opera\opera.exe",
        ],
        "which_names": ("opera",),
        "user_data_dir": r"%APPDATA%\Opera Software\Opera Stable",
    },
    {
        "id": "chromium",
        "name": "Chromium",
        "kind": "chromium",
        "supports_extension": True,
        "exe_paths": [
            r"%LOCALAPPDATA%\Chromium\Application\chrome.exe",
            r"C:\Program Files\Chromium\Application\chrome.exe",
        ],
        "which_names": ("chromium", "chromium-browser"),
        "user_data_dir": r"%LOCALAPPDATA%\Chromium\User Data",
    },
    {
        "id": "firefox",
        "name": "Mozilla Firefox",
        "kind": "firefox",
        "supports_extension": False,
        "exe_paths": [
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
            r"%LOCALAPPDATA%\Mozilla Firefox\firefox.exe",
        ],
        "which_names": ("firefox",),
        "user_data_dir": r"%APPDATA%\Mozilla\Firefox",
    },
]

_BROWSER_MAP: Dict[str, Dict[str, Any]] = {b["id"]: b for b in BROWSER_CATALOG}


def _normalize_browser_id(browser_id: Optional[str]) -> str:
    """Validate and normalize a browser identifier, defaulting to 'chrome'."""
    bid = (browser_id or "chrome").strip().lower()
    if bid not in _BROWSER_MAP:
        raise ValueError(f"Unsupported browser '{browser_id}'. Supported: {', '.join(_BROWSER_MAP.keys())}")
    return bid


def find_browser_executable(browser_id: str = "chrome") -> Optional[str]:
    """Locate the executable for a given browser ID on the host system."""
    bid = _normalize_browser_id(browser_id)
    meta = _BROWSER_MAP[bid]
    for raw_path in meta["exe_paths"]:
        path = os.path.expandvars(raw_path)
        if path and os.path.isfile(path):
            return path
    for bin_name in meta["which_names"]:
        found = shutil.which(bin_name)
        if found:
            return found
    return None


def find_chrome_executable() -> Optional[str]:
    """Locate the Google Chrome executable on the host system (backward-compatible helper)."""
    return find_browser_executable("chrome")


def _get_browser_user_data_dir(browser_id: str = "chrome") -> str:
    """Return the host path to the specified browser's profile data directory."""
    bid = _normalize_browser_id(browser_id)
    return os.path.expandvars(_BROWSER_MAP[bid]["user_data_dir"])


def _get_chrome_user_data_dir() -> str:
    """Return the host path to Chrome's User Data directory."""
    return _get_browser_user_data_dir("chrome")


def _sort_profile_key(directory: str) -> tuple:
    """Order Default first, followed by Profile 1, Profile 2, etc."""
    if directory == "Default":
        return (0, 0, directory)
    if directory.startswith("Profile "):
        suffix = directory.replace("Profile ", "", 1)
        if suffix.isdigit():
            return (1, int(suffix), directory)
    return (2, 0, directory)


def _read_profile_prefs_name(user_data_dir: str, directory: str) -> Tuple[str, str]:
    """Read display name and email from a profile's Preferences file if Local State has not flushed yet."""
    prefs_path = os.path.join(user_data_dir, directory, "Preferences")
    if not os.path.isfile(prefs_path):
        return "", ""
    try:
        with open(prefs_path, "r", encoding="utf-8") as f:
            prefs = json.load(f)
        prof_name = ((prefs.get("profile") or {}).get("name") or "").strip()
        acc_list = prefs.get("account_info") or []
        email = ""
        if isinstance(acc_list, list) and acc_list and isinstance(acc_list[0], dict):
            email = (acc_list[0].get("email") or "").strip()
        return prof_name, email
    except Exception:
        return "", ""


def _match_synced_account(profile_name: str, email: str, synced_accounts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    for acc in synced_accounts:
        acc_name_lower = (acc.get("name") or "").lower()
        if email and email.lower() in acc_name_lower:
            return acc
        if profile_name and profile_name.lower() in acc_name_lower:
            return acc
    return None


def _list_firefox_profiles(browser_meta: Dict[str, Any], synced_accounts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Discover Mozilla Firefox profiles from profiles.ini."""
    ff_root = os.path.expandvars(browser_meta["user_data_dir"])
    ini_path = os.path.join(ff_root, "profiles.ini")
    profiles: List[Dict[str, Any]] = []
    if not os.path.isfile(ini_path):
        return profiles

    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read(ini_path, encoding="utf-8")
    except Exception:
        return profiles

    for sec in cp.sections():
        if not sec.startswith("Profile"):
            continue
        pname = (cp.get(sec, "Name", fallback="default") or "default").strip()
        matched_acc = _match_synced_account(pname, "", synced_accounts)
        profiles.append({
            "browser_id": browser_meta["id"],
            "browser_name": browser_meta["name"],
            "supports_extension": bool(browser_meta["supports_extension"]),
            "directory": pname,
            "name": pname,
            "email": "",
            "display_label": pname,
            "is_synced": matched_acc is not None,
            "account_id": matched_acc["id"] if matched_acc else None,
            "account_status": matched_acc["status"] if matched_acc else "not_synced",
            "is_active": matched_acc["is_active"] if matched_acc else False,
        })
    return profiles


def list_browser_profiles(browser_id: Optional[str] = "chrome") -> List[Dict[str, Any]]:
    """
    Discover profiles for a specific installed browser (or Chromium Local State + Preferences).
    """
    bid = _normalize_browser_id(browser_id)
    meta_browser = _BROWSER_MAP[bid]
    synced_accounts = db.list_accounts()

    if meta_browser["kind"] == "firefox":
        return _list_firefox_profiles(meta_browser, synced_accounts)

    user_data_dir = _get_browser_user_data_dir(bid)
    local_state_path = os.path.join(user_data_dir, "Local State")
    info_cache: Dict[str, Any] = {}

    if os.path.isfile(local_state_path):
        try:
            with open(local_state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw_cache = data.get("profile", {}).get("info_cache", {})
            if isinstance(raw_cache, dict):
                info_cache = raw_cache
        except Exception as exc:
            logger.warning("Failed to read %s Local State: %s", meta_browser["name"], exc)

    discovered_dirs = set(info_cache.keys())
    if os.path.isdir(user_data_dir):
        try:
            for entry in os.listdir(user_data_dir):
                full = os.path.join(user_data_dir, entry)
                if not os.path.isdir(full):
                    continue
                if entry == "Default" or entry.startswith("Profile ") or os.path.isfile(os.path.join(full, "Preferences")):
                    if entry not in ("System Profile", "Guest Profile"):
                        discovered_dirs.add(entry)
        except Exception:
            pass

    if not discovered_dirs:
        return []

    profiles: List[Dict[str, Any]] = []
    for directory in sorted(discovered_dirs, key=_sort_profile_key):
        meta = info_cache.get(directory) or {}
        if not isinstance(meta, dict):
            meta = {}

        pref_name, pref_email = _read_profile_prefs_name(user_data_dir, directory)
        profile_name = (meta.get("name") or pref_name or directory).strip()
        email = (meta.get("user_name") or pref_email or "").strip()
        matched_acc = _match_synced_account(profile_name, email, synced_accounts)

        display_label = f"{profile_name} ({email})" if email else profile_name
        profiles.append({
            "browser_id": bid,
            "browser_name": meta_browser["name"],
            "supports_extension": bool(meta_browser["supports_extension"]),
            "directory": directory,
            "name": profile_name,
            "email": email,
            "display_label": display_label,
            "is_synced": matched_acc is not None,
            "account_id": matched_acc["id"] if matched_acc else None,
            "account_status": matched_acc["status"] if matched_acc else "not_synced",
            "is_active": matched_acc["is_active"] if matched_acc else False,
        })

    return profiles


def list_chrome_profiles(browser_id: Optional[str] = "chrome") -> List[Dict[str, Any]]:
    """Discover Chrome profiles (backward-compatible wrapper around list_browser_profiles)."""
    return list_browser_profiles(browser_id or "chrome")


def list_installed_browsers() -> List[Dict[str, Any]]:
    """Detect all supported browsers installed on the host system along with their local profiles."""
    installed: List[Dict[str, Any]] = []
    for entry in BROWSER_CATALOG:
        bid = entry["id"]
        exe = find_browser_executable(bid)
        if not exe:
            continue
        profs = list_browser_profiles(bid)
        installed.append({
            "id": bid,
            "name": entry["name"],
            "kind": entry["kind"],
            "supports_extension": bool(entry["supports_extension"]),
            "executable": exe,
            "profile_count": len(profs),
            "profiles": profs,
        })
    return installed


def get_next_profile_directory(browser_id: str = "chrome") -> str:
    """Compute the next unused `Profile N` directory name for a Chromium browser."""
    existing = {p["directory"] for p in list_browser_profiles(browser_id)}
    max_num = 0
    for d in existing:
        if d.startswith("Profile "):
            suffix = d.replace("Profile ", "", 1).strip()
            if suffix.isdigit():
                max_num = max(max_num, int(suffix))
    candidate = f"Profile {max_num + 1}"
    while candidate in existing:
        max_num += 1
        candidate = f"Profile {max_num + 1}"
    return candidate


def _spawn_browser(exe_path: str, browser_kind: str, profile_directory: str, target_url: str) -> None:
    """Launch a browser executable detached with strict argument list (no shell=True)."""
    if browser_kind == "firefox":
        args = [exe_path, "-P", profile_directory, target_url]
    else:
        args = [exe_path, f"--profile-directory={profile_directory}", target_url]

    popen_kwargs: Dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
    else:
        popen_kwargs["start_new_session"] = True

    subprocess.Popen(args, **popen_kwargs)


def resolve_profile_directory(
    profile_directory: Optional[str] = None,
    account_id: Optional[str] = None,
    email: Optional[str] = None,
    browser_id: str = "chrome",
) -> Optional[Dict[str, Any]]:
    """
    Resolve a requested browser profile against discovered local profiles.
    Returns the matched profile dict or None if invalid.
    """
    profiles = list_browser_profiles(browser_id)
    if not profiles:
        return None

    if profile_directory:
        return next((p for p in profiles if p["directory"] == profile_directory), None)

    if account_id:
        match = next((p for p in profiles if p.get("account_id") == account_id), None)
        if match:
            return match

    if email:
        target = email.strip().lower()
        match = next((p for p in profiles if (p.get("email") or "").lower() == target), None)
        if match:
            return match

    return None


def launch_browser_profile(
    browser_id: str = "chrome",
    profile_directory: Optional[str] = None,
    account_id: Optional[str] = None,
    email: Optional[str] = None,
    url: str = ALLOWED_LAUNCH_URL_PREFIX,
) -> Dict[str, Any]:
    """
    Safely launch the requested installed browser on the specified profile directly to claude.ai.
    Raises ValueError for invalid parameters or FileNotFoundError if the browser is not installed.
    """
    bid = _normalize_browser_id(browser_id)
    browser_meta = _BROWSER_MAP[bid]
    exe = find_browser_executable(bid)
    if not exe:
        raise FileNotFoundError(f"{browser_meta['name']} executable was not found on this machine.")

    target_url = (url or ALLOWED_LAUNCH_URL_PREFIX).strip()
    if not target_url.startswith(ALLOWED_LAUNCH_URL_PREFIX):
        raise ValueError("Launch URL must start with https://claude.ai")

    profile = resolve_profile_directory(
        profile_directory=profile_directory,
        account_id=account_id,
        email=email,
        browser_id=bid,
    )
    if not profile:
        raise ValueError(f"Requested profile was not found in {browser_meta['name']}.")

    _spawn_browser(exe, browser_meta["kind"], profile["directory"], target_url)
    logger.info(
        "Launched %s profile '%s' (%s) -> %s",
        browser_meta["name"],
        profile["directory"],
        profile["display_label"],
        target_url,
    )
    return {
        "success": True,
        "browser": bid,
        "browser_name": browser_meta["name"],
        "profile": profile,
        "message": f"Opened {browser_meta['name']} profile '{profile['display_label']}' to claude.ai.",
    }


def launch_chrome_profile(
    profile_directory: Optional[str] = None,
    account_id: Optional[str] = None,
    email: Optional[str] = None,
    url: str = ALLOWED_LAUNCH_URL_PREFIX,
    browser_id: str = "chrome",
) -> Dict[str, Any]:
    """Backward-compatible wrapper around launch_browser_profile."""
    return launch_browser_profile(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_id=account_id,
        email=email,
        url=url,
    )


def create_and_launch_browser_profile(
    browser_id: str = "chrome",
    profile_name: Optional[str] = None,
    custom_directory: Optional[str] = None,
    url: str = ALLOWED_LAUNCH_URL_PREFIX,
) -> Dict[str, Any]:
    """
    Create a brand-new profile in the chosen installed browser and launch it directly to https://claude.ai.
    """
    bid = _normalize_browser_id(browser_id)
    browser_meta = _BROWSER_MAP[bid]
    exe = find_browser_executable(bid)
    if not exe:
        raise FileNotFoundError(f"{browser_meta['name']} executable was not found on this machine.")

    target_url = (url or ALLOWED_LAUNCH_URL_PREFIX).strip()
    if not target_url.startswith(ALLOWED_LAUNCH_URL_PREFIX):
        raise ValueError("Launch URL must start with https://claude.ai")

    if browser_meta["kind"] == "firefox":
        clean_name = re.sub(r"[^A-Za-z0-9 _\-]", "", (profile_name or "").strip())[:40] or "Poly Profile"
        subprocess.run(
            [exe, "-CreateProfile", clean_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        _spawn_browser(exe, "firefox", clean_name, target_url)
        created_profile = resolve_profile_directory(profile_directory=clean_name, browser_id=bid) or {
            "browser_id": bid,
            "browser_name": browser_meta["name"],
            "supports_extension": False,
            "directory": clean_name,
            "name": clean_name,
            "email": "",
            "display_label": clean_name,
            "is_synced": False,
            "account_id": None,
            "account_status": "not_synced",
            "is_active": False,
        }
        return {
            "success": True,
            "browser": bid,
            "browser_name": browser_meta["name"],
            "profile": created_profile,
            "profiles": list_browser_profiles(bid),
            "message": f"Opened {browser_meta['name']} profile '{clean_name}' on claude.ai.",
        }

    user_data_dir = _get_browser_user_data_dir(bid)
    if custom_directory:
        clean_dir = custom_directory.strip()
        if not SAFE_DIR_PATTERN.match(clean_dir) or clean_dir in ("System Profile", "Guest Profile"):
            raise ValueError(f"Invalid {browser_meta['name']} profile directory name.")
        directory = clean_dir
    else:
        directory = get_next_profile_directory(bid)

    clean_name = (profile_name or "").strip()[:48] or directory
    profile_path = os.path.join(user_data_dir, directory)
    os.makedirs(profile_path, exist_ok=True)

    prefs_path = os.path.join(profile_path, "Preferences")
    if not os.path.isfile(prefs_path):
        with open(prefs_path, "w", encoding="utf-8") as f:
            json.dump({"profile": {"name": clean_name}}, f)

    _spawn_browser(exe, "chromium", directory, target_url)
    logger.info("Created & launched new %s profile '%s' (%s) -> %s", browser_meta["name"], directory, clean_name, target_url)

    created_profile = resolve_profile_directory(profile_directory=directory, browser_id=bid) or {
        "browser_id": bid,
        "browser_name": browser_meta["name"],
        "supports_extension": bool(browser_meta["supports_extension"]),
        "directory": directory,
        "name": clean_name,
        "email": "",
        "display_label": clean_name,
        "is_synced": False,
        "account_id": None,
        "account_status": "not_synced",
        "is_active": False,
    }
    return {
        "success": True,
        "browser": bid,
        "browser_name": browser_meta["name"],
        "profile": created_profile,
        "profiles": list_browser_profiles(bid),
        "message": f"Created & opened {browser_meta['name']} profile '{clean_name}' ({directory}) on claude.ai.",
    }


def create_and_launch_chrome_profile(
    profile_name: Optional[str] = None,
    custom_directory: Optional[str] = None,
    url: str = ALLOWED_LAUNCH_URL_PREFIX,
    browser_id: str = "chrome",
) -> Dict[str, Any]:
    """Backward-compatible wrapper around create_and_launch_browser_profile."""
    return create_and_launch_browser_profile(
        browser_id=browser_id,
        profile_name=profile_name,
        custom_directory=custom_directory,
        url=url,
    )
