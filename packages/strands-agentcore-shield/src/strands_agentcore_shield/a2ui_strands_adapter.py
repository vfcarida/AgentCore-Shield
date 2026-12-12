"""A2UI 1.0 bridge for Python Strands agents served over AG-UI.

``ShieldA2UIStrandsAgent`` wraps an inner agent that exposes ``async def run(input_data)``
(for example ``ag_ui_strands.StrandsAgent``). Inner events pass through unchanged, except
``CUSTOM`` events named ``shield.a2ui``. Those carry A2UI envelopes from a Strands tool.
The adapter validates them against a security catalog and emits AG-UI
``ACTIVITY_SNAPSHOT`` events (``activityType: "a2ui-surface"``, ``replace: true``).

Sensitive values never pass through the LLM. A surface refers to them with a binding,
``{"@path": "/serverVerifiedDiff"}``. The adapter fills the bound path from a server-side
provider and rejects any LLM-supplied data for a bound path.

Only standard AG-UI event types are emitted: ``ACTIVITY_SNAPSHOT`` and ``RUN_ERROR``.
"""

from __future__ import annotations

import copy
import inspect
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from .errors import A2UIValidationError

A2UI_VERSION = "1.0"
ACTIVITY_TYPE = "a2ui-surface"
HOOK_EVENT_NAME = "shield.a2ui"
ENVELOPE_KEYS = ("createSurface", "updateComponents", "updateDataModel", "deleteSurface")
FORBIDDEN_KEYS = frozenset({"theme", "primaryColor", "themeprimaryColor"})
BINDING_KEY = "@path"

MAX_COMPONENTS = 64
MAX_DEPTH = 8
MAX_STRING = 2000
MAX_JSON_DEPTH = 12

_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_POINTER = re.compile(r"(/[A-Za-z0-9_-]{1,64}){1,8}")
_RESERVED_COMPONENT_KEYS = frozenset({"id", "component", "children"})


@dataclass(frozen=True)
class ComponentSpec:
    """Security catalog entry for one component type.

    Attributes:
        props: Allowed property names besides ``id``, ``component``, and ``children``.
        child_types: Component types allowed as children. Empty means a leaf.
    """

    props: frozenset[str] = frozenset()
    child_types: frozenset[str] = frozenset()


_LEAVES = frozenset({"Text", "Badge", "DiffView", "Button"})
_CONTAINERS = frozenset({"Column", "Row", "Card"})


@dataclass(frozen=True)
class SecurityCatalog:
    """The set of components, properties, and events a surface may use."""

    catalog_id: str
    components: Mapping[str, ComponentSpec]
    allowed_events: frozenset[str] = frozenset()


DEFAULT_CATALOG = SecurityCatalog(
    catalog_id="agentcore-shield/security-catalog/1.0",
    components={
        "Column": ComponentSpec(child_types=_LEAVES | _CONTAINERS),
        "Row": ComponentSpec(child_types=_LEAVES | _CONTAINERS),
        "Card": ComponentSpec(props=frozenset({"title"}), child_types=_LEAVES | {"Column", "Row"}),
        "Text": ComponentSpec(props=frozenset({"text", "variant"})),
        "Badge": ComponentSpec(props=frozenset({"label", "tone"})),
        "DiffView": ComponentSpec(props=frozenset({"diff"})),
        "Button": ComponentSpec(props=frozenset({"label", "action"})),
    },
    allowed_events=frozenset({"approve", "reject"}),
)
"""The catalog a surface is checked against unless you pass another one.

Components: Column, Row, Card, Text, Badge, DiffView and Button, each with its allowed properties and child types.
Events: approve and reject.
"""


def _fail(code: str, detail: str = "") -> A2UIValidationError:
    return A2UIValidationError(code, detail)


def _check_forbidden_keys(value: Any, depth: int = 0) -> None:
    """Reject forbidden keys, oversize strings, and over-deep or non-JSON values."""
    if depth > MAX_JSON_DEPTH:
        raise _fail("a2ui.too_deep")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _fail("a2ui.bad_key")
            if key in FORBIDDEN_KEYS:
                raise _fail("a2ui.forbidden_key", key)
            _check_forbidden_keys(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_forbidden_keys(item, depth + 1)
    elif isinstance(value, str):
        if len(value) > MAX_STRING:
            raise _fail("a2ui.string_too_long")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise _fail("a2ui.bad_value_type")


def _check_id(value: Any, code: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise _fail(code)
    return value


def _check_pointer(value: Any) -> str:
    if not isinstance(value, str) or not _POINTER.fullmatch(value):
        raise _fail("a2ui.bad_path")
    return value


def _paths_overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _is_binding(value: Any) -> bool:
    return isinstance(value, dict) and BINDING_KEY in value


def _check_prop_value(value: Any, prop: str, catalog: SecurityCatalog) -> str | None:
    """Validate one property value. Returns the bound path if it is a binding."""
    if _is_binding(value):
        if set(value) != {BINDING_KEY}:
            raise _fail("a2ui.bad_binding")
        return _check_pointer(value[BINDING_KEY])
    if isinstance(value, (dict, list)):
        raise _fail("a2ui.bad_prop_value", prop)
    if prop == "action" and value not in catalog.allowed_events:
        raise _fail("a2ui.event_not_allowed")
    return None


def validate_components(
    components: Any, catalog: SecurityCatalog = DEFAULT_CATALOG
) -> frozenset[str]:
    """Validate a flat component list and return the set of bound paths.

    Checks: types and properties against the catalog, unique ids, a ``root`` component,
    existing and singly-referenced children, allowed parent-child types, no orphans, and
    limits on count and depth.
    """
    if not isinstance(components, list) or not components:
        raise _fail("a2ui.components_required")
    if len(components) > MAX_COMPONENTS:
        raise _fail("a2ui.too_many_components")
    by_id: dict[str, dict[str, Any]] = {}
    bound: set[str] = set()
    for comp in components:
        if not isinstance(comp, dict):
            raise _fail("a2ui.bad_component")
        cid = _check_id(comp.get("id"), "a2ui.bad_component_id")
        if cid in by_id:
            raise _fail("a2ui.duplicate_id")
        ctype = comp.get("component")
        spec = catalog.components.get(ctype) if isinstance(ctype, str) else None
        if spec is None:
            raise _fail("a2ui.component_not_in_catalog")
        for key, value in comp.items():
            if key in _RESERVED_COMPONENT_KEYS:
                continue
            if key not in spec.props:
                raise _fail("a2ui.prop_not_in_catalog", key)
            path = _check_prop_value(value, key, catalog)
            if path is not None:
                bound.add(path)
        children = comp.get("children", [])
        if not isinstance(children, list) or (children and not spec.child_types):
            raise _fail("a2ui.children_not_allowed")
        by_id[cid] = comp
    if "root" not in by_id:
        raise _fail("a2ui.root_required")

    seen: set[str] = set()

    def walk(cid: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise _fail("a2ui.too_deep")
        if cid in seen:
            raise _fail("a2ui.shared_or_cyclic_child")
        seen.add(cid)
        parent = by_id[cid]
        allowed = catalog.components[parent["component"]].child_types
        for child_id in parent.get("children", []):
            child = by_id.get(child_id) if isinstance(child_id, str) else None
            if child is None:
                raise _fail("a2ui.unknown_child")
            if child["component"] not in allowed:
                raise _fail("a2ui.child_type_not_allowed")
            walk(child_id, depth + 1)

    walk("root", 1)
    if seen != set(by_id):
        raise _fail("a2ui.orphan_component")
    return frozenset(bound)


def validate_envelope(
    envelope: Any, catalog: SecurityCatalog = DEFAULT_CATALOG
) -> tuple[str, dict[str, Any]]:
    """Validate the shape of one envelope. Returns ``(kind, body)``.

    This checks one envelope in isolation. Surface state rules (create before update,
    bound-path ownership) are enforced by the adapter.

    Raises:
        A2UIValidationError: With a stable ``code`` and no envelope content in the message.
    """
    if not isinstance(envelope, dict):
        raise _fail("a2ui.bad_envelope")
    _check_forbidden_keys(envelope)
    kinds = [k for k in envelope if k in ENVELOPE_KEYS]
    extra = set(envelope) - set(ENVELOPE_KEYS) - {"version"}
    if len(kinds) != 1 or extra:
        raise _fail("a2ui.bad_envelope")
    if envelope.get("version", A2UI_VERSION) != A2UI_VERSION:
        raise _fail("a2ui.bad_version")
    kind = kinds[0]
    body = envelope[kind]
    if not isinstance(body, dict):
        raise _fail("a2ui.bad_envelope")
    _check_id(body.get("surfaceId"), "a2ui.bad_surface_id")
    allowed_fields = {
        "createSurface": {"surfaceId", "catalogId"},
        "updateComponents": {"surfaceId", "components"},
        "updateDataModel": {"surfaceId", "path", "value"},
        "deleteSurface": {"surfaceId"},
    }[kind]
    if set(body) - allowed_fields:
        raise _fail("a2ui.unknown_field")
    if kind == "createSurface" and body.get("catalogId") != catalog.catalog_id:
        raise _fail("a2ui.catalog_mismatch")
    if kind == "updateComponents":
        validate_components(body.get("components"), catalog)
    if kind == "updateDataModel":
        _check_pointer(body.get("path"))
        if "value" not in body or _is_binding(body["value"]):
            raise _fail("a2ui.bad_data_value")
    return kind, body


ServerDataProvider = Callable[[str], "Mapping[str, Any] | Awaitable[Mapping[str, Any]]"]


class InnerAgent(Protocol):
    """The part of an AG-UI agent that the adapter needs."""

    def run(self, input_data: Any, **kwargs: Any) -> AsyncIterator[Any]:
        """Yield AG-UI events for one run. Extra keyword arguments (for example
        ``invocation_state``) are passed through by the adapter."""
        ...


@dataclass
class _Surface:
    components: list[dict[str, Any]] | None = None
    bound_paths: frozenset[str] = frozenset()
    llm_data: dict[str, Any] = field(default_factory=dict)


def _event_dict(event: Any) -> Mapping[str, Any] | None:
    if isinstance(event, Mapping):
        return event
    dump = getattr(event, "model_dump", None)
    if callable(dump):
        try:
            data = dump(by_alias=True, mode="json")
        except Exception:  # noqa: BLE001 - pass-through events must never break the stream
            return None
        return data if isinstance(data, Mapping) else None
    return None


class ShieldA2UIStrandsAgent:
    """Wrap an AG-UI Strands agent and add validated A2UI 1.0 surface events."""

    def __init__(
        self,
        inner: InnerAgent,
        server_data: ServerDataProvider,
        catalog: SecurityCatalog = DEFAULT_CATALOG,
    ) -> None:
        """Create the adapter.

        Args:
            inner: The agent to wrap.
            server_data: Maps a surface ID to ``{pointer: value}`` for server-verified values.
                Values never reach the LLM through this adapter.
            catalog: The component security catalog.
        """
        self._inner = inner
        self._server_data = server_data
        self._catalog = catalog

    async def run(self, input_data: Any, **kwargs: Any) -> AsyncIterator[Any]:
        """Stream inner events, converting ``shield.a2ui`` hooks into surface snapshots.

        Extra keyword arguments are passed to the inner agent unchanged. On a validation
        failure the adapter emits one ``RUN_ERROR`` event with a stable code and no
        surface content, then stops.
        """
        surfaces: dict[str, _Surface] = {}
        async for event in self._inner.run(input_data, **kwargs):
            data = _event_dict(event)
            if data is None or data.get("type") != "CUSTOM" or data.get("name") != HOOK_EVENT_NAME:
                yield event
                continue
            try:
                for snapshot in await self._handle(data.get("value"), surfaces):
                    yield snapshot
            except A2UIValidationError as exc:
                yield {"type": "RUN_ERROR", "message": "A2UI validation failed", "code": exc.code}
                return

    async def _handle(self, value: Any, surfaces: dict[str, _Surface]) -> list[dict[str, Any]]:
        envelopes = value if isinstance(value, list) else [value]
        if not envelopes or len(envelopes) > MAX_COMPONENTS:
            raise _fail("a2ui.bad_envelope")
        changed: dict[str, None] = {}
        deleted: dict[str, dict[str, Any]] = {}
        for envelope in envelopes:
            kind, body = validate_envelope(envelope, self._catalog)
            sid = body["surfaceId"]
            if kind == "createSurface":
                if sid in surfaces:
                    raise _fail("a2ui.surface_exists")
                surfaces[sid] = _Surface()
            elif sid not in surfaces:
                raise _fail("a2ui.surface_unknown")
            elif kind == "updateComponents":
                surface = surfaces[sid]
                bound = validate_components(body["components"], self._catalog)
                if any(_paths_overlap(p, b) for p in surface.llm_data for b in bound):
                    raise _fail("a2ui.bound_path_has_llm_data")
                surface.components = copy.deepcopy(body["components"])
                surface.bound_paths = bound
            elif kind == "updateDataModel":
                surface = surfaces[sid]
                if any(_paths_overlap(body["path"], b) for b in surface.bound_paths):
                    raise _fail("a2ui.bound_path_is_server_only")
                surface.llm_data[body["path"]] = copy.deepcopy(body["value"])
            else:  # deleteSurface
                del surfaces[sid]
                deleted[sid] = {"deleteSurface": {"surfaceId": sid}}
                changed.pop(sid, None)
                continue
            changed[sid] = None
            deleted.pop(sid, None)
        events = [self._snapshot(sid, [{"version": A2UI_VERSION, **msg}]) for sid, msg in deleted.items()]
        for sid in changed:
            events.append(await self._surface_snapshot(sid, surfaces[sid]))
        return events

    async def _surface_snapshot(self, sid: str, surface: _Surface) -> dict[str, Any]:
        messages: list[dict[str, Any]] = [
            {"version": A2UI_VERSION, "createSurface": {"surfaceId": sid, "catalogId": self._catalog.catalog_id}}
        ]
        if surface.components is not None:
            messages.append(
                {"version": A2UI_VERSION, "updateComponents": {"surfaceId": sid, "components": surface.components}}
            )
        for path, value in surface.llm_data.items():
            messages.append(
                {"version": A2UI_VERSION, "updateDataModel": {"surfaceId": sid, "path": path, "value": value}}
            )
        if surface.bound_paths:
            provided = self._server_data(sid)
            if inspect.isawaitable(provided):
                provided = await provided
            for path in sorted(surface.bound_paths):
                if not isinstance(provided, Mapping) or path not in provided:
                    raise _fail("a2ui.bound_path_missing")
                value = provided[path]
                _check_forbidden_keys(value)
                messages.append(
                    {"version": A2UI_VERSION, "updateDataModel": {"surfaceId": sid, "path": path, "value": copy.deepcopy(value)}}
                )
        return self._snapshot(sid, messages)

    @staticmethod
    def _snapshot(surface_id: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "type": "ACTIVITY_SNAPSHOT",
            "messageId": f"a2ui-{surface_id}",
            "activityType": ACTIVITY_TYPE,
            "content": {"version": A2UI_VERSION, "messages": messages},
            "replace": True,
        }
