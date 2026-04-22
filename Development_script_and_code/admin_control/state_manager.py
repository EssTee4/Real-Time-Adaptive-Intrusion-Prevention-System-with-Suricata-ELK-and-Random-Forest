from __future__ import annotations

import json
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple, Optional


PROJECT_ROOT = Path("/home/esstee/Desktop/project")
STATE_DIR = PROJECT_ROOT / "admin_control" / "state"
BLACKLIST_FILE = STATE_DIR / "blacklist.json"
WHITELIST_FILE = STATE_DIR / "whitelist.json"
AUDIT_LOG_FILE = STATE_DIR / "audit_log.jsonl"


def ensure_state_files() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if not BLACKLIST_FILE.exists():
        BLACKLIST_FILE.write_text("[]", encoding="utf-8")
    if not WHITELIST_FILE.exists():
        WHITELIST_FILE.write_text("[]", encoding="utf-8")
    if not AUDIT_LOG_FILE.exists():
        AUDIT_LOG_FILE.touch()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def validate_ipv4(ip: str) -> str:
    ip = ip.strip()
    parsed = ipaddress.ip_address(ip)
    if parsed.version != 4:
        raise ValueError(f"Only IPv4 is supported: {ip}")
    return ip


def normalize_pair(src_ip: str, dest_ip: str) -> Tuple[str, str]:
    return validate_ipv4(src_ip), validate_ipv4(dest_ip)


def pair_key(src_ip: str, dest_ip: str) -> str:
    src_ip, dest_ip = normalize_pair(src_ip, dest_ip)
    return f"{src_ip}->{dest_ip}"


def load_json_list(path: Path) -> List[Dict]:
    ensure_state_files()
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []


def save_json_list(path: Path, data: List[Dict]) -> None:
    ensure_state_files()
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def log_audit(action: str, src_ip: str, dest_ip: str, reason: str = "", extra: Optional[Dict] = None) -> None:
    ensure_state_files()
    record = {
        "timestamp": utc_now_iso(),
        "action": action,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "reason": reason,
        "extra": extra or {},
    }
    with AUDIT_LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def list_blacklist() -> List[Dict]:
    items = load_json_list(BLACKLIST_FILE)
    return sorted(items, key=lambda x: x.get("created_at", ""))


def list_whitelist() -> List[Dict]:
    items = load_json_list(WHITELIST_FILE)
    now = datetime.now(timezone.utc)
    active = []

    changed = False
    for item in items:
        expires_at = item.get("expires_at")
        if not expires_at:
            continue
        try:
            if parse_iso(expires_at) > now:
                active.append(item)
            else:
                changed = True
        except Exception:
            changed = True

    if changed:
        save_json_list(WHITELIST_FILE, active)

    return sorted(active, key=lambda x: x.get("expires_at", ""))


def is_whitelisted(src_ip: str, dest_ip: str) -> bool:
    key = pair_key(src_ip, dest_ip)
    for item in list_whitelist():
        if item.get("pair_key") == key:
            return True
    return False


def add_blacklist(src_ip: str, dest_ip: str, rule: str = "", reason: str = "ml_block") -> None:
    src_ip, dest_ip = normalize_pair(src_ip, dest_ip)
    key = pair_key(src_ip, dest_ip)

    items = list_blacklist()
    if any(x.get("pair_key") == key for x in items):
        return

    entry = {
        "pair_key": key,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "created_at": utc_now_iso(),
        "rule": rule,
        "reason": reason,
    }
    items.append(entry)
    save_json_list(BLACKLIST_FILE, items)
    log_audit("blacklist_add", src_ip, dest_ip, reason=reason, extra={"rule": rule})


def remove_blacklist(src_ip: str, dest_ip: str, reason: str = "manual_unblock") -> bool:
    src_ip, dest_ip = normalize_pair(src_ip, dest_ip)
    key = pair_key(src_ip, dest_ip)

    items = list_blacklist()
    new_items = [x for x in items if x.get("pair_key") != key]

    changed = len(new_items) != len(items)
    if changed:
        save_json_list(BLACKLIST_FILE, new_items)
        log_audit("blacklist_remove", src_ip, dest_ip, reason=reason)
    return changed


def add_whitelist(src_ip: str, dest_ip: str, duration_days: float, reason: str = "manual_whitelist") -> Dict:
    src_ip, dest_ip = normalize_pair(src_ip, dest_ip)
    key = pair_key(src_ip, dest_ip)

    items = list_whitelist()
    items = [x for x in items if x.get("pair_key") != key]

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=duration_days)

    entry = {
        "pair_key": key,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "reason": reason,
    }
    items.append(entry)
    save_json_list(WHITELIST_FILE, items)
    log_audit(
        "whitelist_add",
        src_ip,
        dest_ip,
        reason=reason,
        extra={"duration_days": duration_days, "expires_at": expires_at.isoformat()},
    )
    return entry


def remove_whitelist(src_ip: str, dest_ip: str, reason: str = "manual_whitelist_remove") -> bool:
    src_ip, dest_ip = normalize_pair(src_ip, dest_ip)
    key = pair_key(src_ip, dest_ip)

    items = list_whitelist()
    new_items = [x for x in items if x.get("pair_key") != key]

    changed = len(new_items) != len(items)
    if changed:
        save_json_list(WHITELIST_FILE, new_items)
        log_audit("whitelist_remove", src_ip, dest_ip, reason=reason)
    return changed