"""Role-Based Access Control (RBAC) policy engine for local/team governance."""

from typing import Dict, Set

ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "viewer": {
        "scan:read",
        "triage:read",
        "audit:read",
        "scanners:read",
    },
    "developer": {
        "scan:read",
        "scan:run",
        "triage:read",
        "triage:edit",
        "audit:read",
        "scanners:read",
    },
    "security_reviewer": {
        "scan:read",
        "scan:run",
        "triage:read",
        "triage:edit",
        "asvs:signoff",
        "audit:read",
        "scanners:read",
    },
    "release_manager": {
        "scan:read",
        "scan:run",
        "triage:read",
        "triage:edit",
        "asvs:signoff",
        "release:approve",
        "audit:read",
        "scanners:read",
    },
    "admin": {"*"},
}


def has_permission(role: str, action: str) -> bool:
    perms = ROLE_PERMISSIONS.get((role or "").strip().lower(), set())
    return "*" in perms or action in perms


def require_permission(role: str, action: str) -> None:
    if not has_permission(role, action):
        raise PermissionError(f"Role '{role}' is not authorized for action '{action}'.")
