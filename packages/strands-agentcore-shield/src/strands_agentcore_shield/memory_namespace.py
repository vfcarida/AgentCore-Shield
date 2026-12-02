"""Memory namespace templates with leading and trailing slashes.

Example template: ``/tenants/{tenantId}/actors/{actorId}/``. The trailing slash makes
``/tenants/tenant1/`` not a prefix of ``/tenants/tenant10/``, so prefix matching on
namespaces cannot cross tenants.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from .errors import NamespaceError

_PLACEHOLDER = re.compile(r"\{([A-Za-z][A-Za-z0-9_]*)\}")
_VALUE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_SEGMENT = re.compile(r"[A-Za-z0-9_.{}-]+")


def validate_value(name: str, value: str) -> str:
    """Return ``value`` if it is a safe single path segment, else raise ``NamespaceError``."""
    if not isinstance(value, str) or not _VALUE.fullmatch(value) or value in (".", ".."):
        raise NamespaceError(f"unsafe value for placeholder {name!r}")
    return value


def resolve_namespace(template: str, values: Mapping[str, str]) -> str:
    """Resolve ``template`` with ``values`` and return a namespace with both slashes.

    Raises:
        NamespaceError: If the template lacks a leading or trailing slash, has an empty or
            unsafe segment, uses a placeholder inside a larger segment, misses a value,
            or any value is not a safe single path segment.
    """
    if len(template) < 2 or not template.startswith("/") or not template.endswith("/"):
        raise NamespaceError("template must start and end with '/'")
    segments = template[1:-1].split("/")
    resolved: list[str] = []
    for seg in segments:
        if not seg or not _SEGMENT.fullmatch(seg) or seg in (".", ".."):
            raise NamespaceError("template contains an empty or unsafe segment")
        match = _PLACEHOLDER.fullmatch(seg)
        if match:
            name = match.group(1)
            if name not in values:
                raise NamespaceError(f"missing value for placeholder {name!r}")
            resolved.append(validate_value(name, values[name]))
        elif "{" in seg or "}" in seg:
            raise NamespaceError("a placeholder must be a whole path segment")
        else:
            resolved.append(seg)
    return "/" + "/".join(resolved) + "/"


QUARANTINE_TEMPLATE = "/quarantine/{tenantId}/{actorId}/"


def quarantine_namespace(tenant_id: str, actor_id: str) -> str:
    """Return ``/quarantine/<tenant>/<actor>/`` for validated values.

    Raises:
        NamespaceError: If either value is not a safe single path segment.
    """
    return resolve_namespace(QUARANTINE_TEMPLATE, {"tenantId": tenant_id, "actorId": actor_id})


def is_within(namespace: str, candidate: str) -> bool:
    """Return True if ``candidate`` equals or is nested under ``namespace``.

    Both arguments must be absolute, slash-terminated, and free of ``.``, ``..``, and empty
    segments. Anything else returns False (fail closed).
    """
    for ns in (namespace, candidate):
        if len(ns) < 2 or not ns.startswith("/") or not ns.endswith("/"):
            return False
        if any(s in ("", ".", "..") for s in ns[1:-1].split("/")):
            return False
    return candidate.startswith(namespace)
