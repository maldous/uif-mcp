"""Morgan MCP, version 1. Authenticated remote transport only."""

import logging
from collections import deque
from contextvars import ContextVar
from typing import get_args
from pydantic import ConfigDict, create_model
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
import json
import re
import time
from contextlib import asynccontextmanager
from threading import Event

import anyio
import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


API_VERSION = 1
VERSION = "1.1.0"
NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
MAX_BODY = 64 * 1024
SHUTDOWN_DETAIL = "Operations listener is shutting down"
RATE_WINDOW_SECONDS = 60
REQUEST_ERRORS = {
    ValueError: (422, "Operation parameters rejected"),
    PermissionError: (403, "Operation is outside the actor's authority"),
    LookupError: (404, "Operation target not found"),
    RuntimeError: (409, "Operation unavailable or target changed"),
}


class RequestLimits:
    """Bound requests before parsing and enforce same-origin and host rules."""

    def __init__(self, app, *, hosts, origins, stopping):
        self.app = app
        self.hosts = hosts
        self.origins = origins
        self.stopping = stopping
        self.usage = deque()

    def _rate_limited(self, path: str) -> bool:
        calls = self.usage
        now = time.monotonic()
        while calls and now - calls[0] >= RATE_WINDOW_SECONDS:
            calls.popleft()
        if len(calls) >= 360:
            return True
        calls.append(now)
        return False

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                headers.extend(
                    [
                        (b"cache-control", b"no-store"),
                        (b"x-content-type-options", b"nosniff"),
                        (b"referrer-policy", b"no-referrer"),
                        (
                            b"content-security-policy",
                            (
                                b"default-src 'self'; object-src 'none'; base-uri 'none'; "
                                b"frame-ancestors 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'"
                            ),
                        ),
                    ]
                )
            await send(message)

        async def reject(code, detail, headers=None):
            await JSONResponse({"detail": detail}, status_code=code, headers=headers)(
                scope,
                receive,
                secure_send,
            )

        if self.stopping():
            return await reject(503, SHUTDOWN_DETAIL)

        headers = Headers(scope=scope)
        if any(
            len(headers.getlist(name)) > 1
            for name in (
                "host",
                "origin",
                "authorization",
                "content-length",
                "content-type",
                "last-event-id",
            )
        ):
            return await reject(400, "Repeated request header")
        if headers.get("host", "").lower() not in self.hosts:
            return await reject(403, "Host is outside the private interface")
        if "origin" in headers and headers["origin"] not in self.origins:
            return await reject(403, "Origin is outside the private interface")
        if self._rate_limited(scope["path"]):
            return await reject(429, "Request rate exceeded", {"Retry-After": "60"})

        length = headers.get("content-length")
        if length is not None:
            if not length.isascii() or not length.isdecimal() or len(length) > 10:
                return await reject(400, "Invalid body size")
            if int(length) > MAX_BODY:
                return await reject(413, "Request body exceeds the size limit")

        if scope["method"] == "POST":
            content_type = (
                headers.get("content-type", "").partition(";")[0].strip().lower()
            )
            if content_type != "application/json":
                return await reject(415, "Request requires application/json")
            body = bytearray()
            try:
                with anyio.fail_after(5):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        chunk = message.get("body", b"")
                        if len(body) + len(chunk) > MAX_BODY:
                            return await reject(
                                413, "Request body exceeds the size limit"
                            )
                        body.extend(chunk)
                        if not message.get("more_body"):
                            break
            except TimeoutError:
                return await reject(408, "Request body timed out")

            async def replay():
                nonlocal body
                if body is not None:
                    payload, body = bytes(body), None
                    return {"type": "http.request", "body": payload, "more_body": False}
                return await receive()

            await self.app(scope, replay, secure_send)
            return
        await self.app(scope, receive, secure_send)


def _call_models(specs: dict) -> dict[str, type]:
    models = {}
    for name, arguments in specs.items():
        if not NAME.fullmatch(name) or name in {"events", "login", "logout", "session"}:
            raise ValueError("Invalid shared operation name")
        fields = {
            param: (kind, None if type(None) in get_args(kind) else ...)
            for param, kind in arguments.items()
        }
        models[name] = create_model(
            name.title().replace("_", "") + "Inputs",
            __config__=ConfigDict(strict=True, extra="forbid"),
            **fields,
        )
    return models


# Each entry has a bounded target in the coordinator or an enrolled read source.
# New core operations do not automatically become MCP tools.
_READS = frozenset(
    {
        "get_system_status",
        "list_projects",
        "get_project_status",
        "list_operations",
        "get_provider_capacity",
        "get_history",
        "compare_history_releases",
        "get_health_report",
        "get_operation_timeline",
        "get_issue_status",
        "search_logs",
        "inspect_error",
        "get_integrations",
        "get_sentry",
        "get_workflow_results",
        "get_deployment_evidence",
        "get_acceptance",
        "get_pull_request",
        "inspect_diff",
        "list_files",
        "read_file",
        "get_file_history",
    }
)


def _allowed(actor, name):
    return (
        actor.get("remote") is True
        and actor.get("human") is False
        and actor.get("role") == "operator"
        and actor.get("actor") == "morgan"
        and name in actor["scopes"]
        and (
            name in _READS
            or (
                name == "ask"
                and actor.get("local_guide") is True
                and {
                    "get_system_status",
                    "list_operations",
                    "get_provider_capacity",
                    "search_logs",
                }.issubset(actor["scopes"])
            )
        )
    )


def _annotations(name: str) -> types.ToolAnnotations:
    # Private ask may advance a conversation and send evidence to a provider.
    read = name in _READS
    return types.ToolAnnotations(
        readOnlyHint=read,
        destructiveHint=False,
        idempotentHint=read,
        openWorldHint=not read,
    )


_PRIVATE_REQUEST = ContextVar("uif_operations_mcp_request", default=False)
_SDK_LOGS = (
    "mcp.server.lowlevel.server",
    "mcp.server.streamable_http",
    "mcp.server.streamable_http_manager",
    "mcp.server.transport_security",
    "mcp.server.session",
    "mcp.shared.session",
)


class OperationsMCP:
    """A stateless endpoint checks the active bearer on every request and tool call."""

    def __init__(
        self,
        models,
        machine_actor,
        invoke,
        *,
        hosts,
        origins,
        max_body,
        drafts=None,
        requests=None,
        invoke_request=None,
    ):
        self._machine_actor = machine_actor
        server = Server("UIF Operations", version=VERSION)

        def scoped_names(actor, binding):
            if (
                binding
                and actor
                and actor.get("remote") is True
                and actor.get("actor") == "morgan"
                and actor.get("role") == "operator"
                and actor.get("human") is False
            ):
                return set(binding.names).intersection(actor["scopes"])
            return set()

        @server.list_tools()
        async def list_tools() -> list[types.Tool]:
            request = server.request_context.request
            actor = await machine_actor(request)
            if actor is None:
                return []
            return (
                [
                    types.Tool(
                        name=name,
                        description=name.replace("_", " ").capitalize(),
                        inputSchema=model.model_json_schema(),
                        annotations=_annotations(name),
                    )
                    for name, model in models.items()
                    if _allowed(actor, name)
                ]
                + (
                    [
                        tool
                        for tool in requests.tools()
                        if tool.name in scoped_names(actor, requests)
                    ]
                    if requests
                    else []
                )
                + (
                    [
                        tool
                        for tool in drafts.tools()
                        if tool.name in scoped_names(actor, drafts)
                    ]
                    if drafts
                    else []
                )
            )

        @server.call_tool(validate_input=False)
        async def call_tool(name: str, arguments: dict) -> dict | types.CallToolResult:
            # The shared dispatcher validates strict types and suppresses raw input in errors.
            request = server.request_context.request
            actor = await machine_actor(request)
            if name in scoped_names(actor, requests):
                try:
                    return await invoke_request(name, arguments)
                except Exception:
                    return self._error(
                        "Owner request unavailable. Check scope and reuse the original request ID on retry."
                    )
            if name in scoped_names(actor, drafts):
                try:
                    return drafts.compose(name, arguments)
                except (ValueError, TypeError, OverflowError, RecursionError):
                    return self._error("Invalid UIF draft inputs")
            if actor is None or name not in models or not _allowed(actor, name):
                return self._error("Operation is outside the machine token's scope")
            try:
                return await invoke(actor, name, arguments)
            except HTTPException as exc:
                return self._error(exc.detail)
            except Exception:  # noqa: BLE001 - The SDK otherwise reports arbitrary exception messages.
                return self._error("Operation failed")

        self.manager = StreamableHTTPSessionManager(
            server,
            stateless=True,
            json_response=True,
            max_request_body_size=max_body,
            security_settings=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=sorted(hosts),
                allowed_origins=sorted(origins),
            ),
        )

    @staticmethod
    def _error(message: str) -> types.CallToolResult:
        return types.CallToolResult(
            isError=True,
            content=[types.TextContent(type="text", text=message)],
        )

    @asynccontextmanager
    async def run(self):
        # The SDK can include supplied names and validation values in its diagnostics.
        # Filter only calls on this listener, retaining logging for other SDK users.
        loggers = [logging.getLogger(name) for name in _SDK_LOGS]

        def outside_private_request(_record: logging.LogRecord) -> bool:
            return not _PRIVATE_REQUEST.get()

        for logger in loggers:
            logger.addFilter(outside_private_request)
        try:
            async with self.manager.run():
                yield
        finally:
            for logger in loggers:
                logger.removeFilter(outside_private_request)

    async def __call__(self, scope, receive, send) -> None:
        request = Request(scope, receive)
        if await self._machine_actor(request) is None:
            response = JSONResponse(
                {"detail": "Machine authentication required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return
        if request.method == "POST":
            body = await request.body()
            try:
                message = types.JSONRPCMessage.model_validate_json(body).root
                if isinstance(message, types.JSONRPCRequest):
                    types.ClientRequest.model_validate(
                        message.model_dump(
                            by_alias=True, mode="json", exclude_none=True
                        )
                    )
                elif isinstance(message, types.JSONRPCNotification):
                    types.ClientNotification.model_validate(
                        message.model_dump(
                            by_alias=True, mode="json", exclude_none=True
                        )
                    )
            except ValueError:
                response = JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid MCP request"},
                    },
                    status_code=400,
                )
                await response(scope, receive, send)
                return

            async def replay():
                nonlocal body
                if body is None:
                    return await receive()
                payload, body = body, None
                return {"type": "http.request", "body": payload, "more_body": False}
        else:
            replay = receive
        token = _PRIVATE_REQUEST.set(True)
        try:
            await self.manager.handle_request(scope, replay, send)
        finally:
            _PRIVATE_REQUEST.reset(token)


ASSERTION = "cf-access-jwt-assertion"
_ISSUER = re.compile(
    r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com"
)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_ORIGIN = re.compile(rf"https://{_LABEL}(?:\.{_LABEL})+")
_AUDIENCE = re.compile(r"[0-9a-f]{64}")
_EMAIL = re.compile(r"[!-?A-~]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+")
_KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_JWKS_MAX = 32 * 1024
_KEY_TTL = 300
_REFRESH_INTERVAL = 10
_JWKS_TIMEOUT = 3

_PROJECT = dict.fromkeys(
    [
        "id",
        "name",
        "enrolled",
        "state",
        "state_type",
        "archived",
        "repository",
        "membership",
        "delivery_eligibility",
        "role",
        "hold_evidence",
        "project_links",
    ]
) | {
    "permissions": dict.fromkeys(["linear_project", "linear_issues"]),
    "monitoring": dict.fromkeys(["linear", "sentry", "deployment"]),
    "repositories": [None],
    "hold_count": None,
    "sentry_projects": [
        dict.fromkeys(["id", "organization", "slug", "source", "link_id"])
    ],
    "deployment_destinations": [dict.fromkeys(["host", "link_id"])],
    "health": dict.fromkeys(["linear", "linear_updated_at"]),
}
_EVENT = dict.fromkeys(
    ["seq", "at", "operation", "stage", "outcome", "level", "release", "attempt"]
)
_GAP = dict.fromkeys(["seq", "kind", "first", "last", "classification"])
_EVENTS = dict.fromkeys(["next_after", "latest"]) | {
    "items": [_EVENT],
    "gaps": [_GAP],
}
_INCIDENT = dict.fromkeys(
    [
        "id",
        "project",
        "component",
        "category",
        "operation",
        "issue",
        "first_seen",
        "last_seen",
        "release",
        "evidence_seq",
        "stage",
        "outcome",
        "observations",
        "state",
        "severity",
        "recovered_at",
    ]
)
_INCIDENTS = dict.fromkeys(["state", "after", "armed_at", "truncated"]) | {
    "items": [_INCIDENT],
}
_INCIDENT_INVESTIGATION = {
    "incident": _INCIDENT,
    "scope": dict.fromkeys(["environment", "impact"]),
    "investigation": dict.fromkeys(["root_cause", "destination_recovery"]),
    "corrective_action": dict.fromkeys(["state", "effect"]),
    "next_checks": [
        {
            "tool": None,
            "arguments": dict.fromkeys(
                ["operation", "issue", "project", "view", "correlation", "release"]
            ),
        }
    ],
    "evidence": dict.fromkeys(
        [
            "state",
            "operation",
            "linear_issue",
            "operation_state",
            "repository",
            "revision",
        ]
    )
    | {"event": _EVENT},
}
_PROJECTIONS = {
    "get_system_status": dict.fromkeys(
        [
            "release",
            "pid",
            "scans",
            "last_sync",
            "excluded",
            "active",
            "state",
            "cpu_seconds",
            "memory_kib",
            "disk_free",
            "observed_at",
            "history",
        ]
    ),
    "list_projects": {
        "state": None,
        "items": [_PROJECT],
        "coverage": None,
        "intake_inventory": dict.fromkeys(["state", "checked_at", "observed_at"])
        | {
            "changes": dict.fromkeys(
                [
                    "added",
                    "no_longer_visible",
                    "renamed",
                    "archived",
                    "restored",
                    "issue_read_grant_changed",
                ]
            ),
        },
        "unobserved": [None],
        "truncated": None,
    },
    "get_project_status": _PROJECT,
    "get_health_report": {
        "incidents": _INCIDENTS,
        "investigation": _INCIDENT_INVESTIGATION,
        "comparison": None,
        "baseline": dict.fromkeys(
            [
                "id",
                "first_seen",
                "last_seen",
                "samples",
                "component",
                "state",
                "reason",
                "release",
                "operation",
                "issue",
            ]
        ),
        "state": None,
        "observed_at": None,
        "items": [
            dict.fromkeys(
                [
                    "id",
                    "component",
                    "state",
                    "reason",
                    "observed_at",
                    "reference",
                    "operation",
                    "issue",
                    "link",
                    "release",
                ]
            )
        ],
    },
    "get_issue_status": dict.fromkeys(
        ["issue", "operation", "stage", "attempt", "error", "retry_at"]
    ),
    "get_history": dict.fromkeys(
        [
            "state",
            "last_sync",
            "latest",
            "retention_days",
            "archive_state",
            "gap_total",
            "next_before_gap",
        ]
    )
    | {
        "gaps": [_GAP],
        "trends": [dict.fromkeys(["day", "level", "total"])],
        "incidents": [dict.fromkeys(["stage", "outcome", "total"])],
        "archives": [dict.fromkeys(["first", "last", "events", "bytes", "integrity"])],
        "archive_stats": dict.fromkeys(["segments", "bytes", "failures"]),
        "disk": dict.fromkeys(["free", "total", "state"]),
    },
    "search_logs": _EVENTS,
    "inspect_error": _EVENT | {"items": [_EVENT]},
    "get_operation_timeline": _EVENTS,
}


_SIDE = dict.fromkeys(["release", "first_seen", "last_seen", "total"]) | {
    "levels": dict.fromkeys(["debug", "info", "warning", "error"])
}
_FILE = dict.fromkeys(["state", "head", "path", "truncated", "reason"])
_RESULT = dict.fromkeys(["state", "revision", "repository", "truncated", "reason"])
_OPERATOR = {
    "list_operations": {"items": [_PROJECTIONS["get_issue_status"]], "truncated": None},
    "compare_history_releases": {"baseline": _SIDE, "candidate": _SIDE},
    "get_provider_capacity": {
        "items": [
            dict.fromkeys(
                ["name", "state", "eligible", "observed_at", "supported", "reachable"]
            )
        ]
    },
    "get_integrations": {
        "state": None,
        "items": [
            dict.fromkeys(["name", "state", "observed_at"])
            | {
                "evidence": {
                    "projects": [
                        {
                            "project": None,
                            "components": [
                                dict.fromkeys(
                                    [
                                        "id",
                                        "state",
                                        "accepted_errors_24h",
                                        "dropped_errors_24h",
                                        "last_ingestion_at",
                                    ]
                                )
                            ],
                        }
                    ],
                    "inventory": dict.fromkeys(["state", "reason"]),
                    "outcomes": dict.fromkeys(["state", "reason", "start", "end"]),
                    "alerts": dict.fromkeys(
                        [
                            "state",
                            "reason",
                            "enabled",
                            "disabled",
                            "truncated",
                            "delivery",
                        ]
                    ),
                    "quota": {"state": None},
                },
            }
        ],
    },
    "get_sentry": dict.fromkeys(
        [
            "state",
            "project",
            "view",
            "period",
            "observed_at",
            "next_cursor",
            "reason",
        ]
    )
    | {
        "items": [
            dict.fromkeys(
                [
                    "id",
                    "component",
                    "issue_id",
                    "timestamp",
                    "level",
                    "environment",
                    "release",
                    "correlation",
                    "version",
                    "revision",
                    "created_at",
                    "released_at",
                    "state",
                    "count",
                    "first_seen",
                    "last_seen",
                    "enabled",
                    "last_triggered",
                ]
            )
            | {"components": [None]}
        ],
    },
    "get_acceptance": _RESULT
    | {"accepted": None, "items": [dict.fromkeys(["criterion", "state"])]},
    "get_pull_request": _RESULT
    | dict.fromkeys(
        ["number", "status", "draft", "merged", "base", "head", "updated_at"]
    ),
    "get_workflow_results": _RESULT
    | {
        "items": [
            dict.fromkeys(["id", "kind", "status", "conclusion", "revision", "attempt"])
        ]
    },
    "get_deployment_evidence": _RESULT
    | {"items": [dict.fromkeys(["id", "status", "revision", "updated_at"])]},
    "list_files": _FILE | {"items": [dict.fromkeys(["path", "executable"])]},
    "read_file": _FILE | {"content": None},
    "get_file_history": _FILE
    | {"items": [dict.fromkeys(["revision", "committed_at"])]},
    "inspect_diff": _FILE
    | {"base": None, "items": [dict.fromkeys(["path", "state", "change", "patch"])]},
    "ask": dict.fromkeys(["state", "generated", "answer", "partial"])
    | {"references": [None], "observation": _PROJECTIONS["get_system_status"]},
}


def _project(value, shape):
    if isinstance(shape, dict) and isinstance(value, dict):
        return {
            field: _project(value[field], rule)
            for field, rule in shape.items()
            if field in value
        }
    if isinstance(shape, list) and isinstance(value, list):
        return [_project(item, shape[0]) for item in value[:128]]
    if shape is None and type(value) in (str, int, float, bool):
        return value
    return None


def _configuration(config):
    rules = {
        "issuer": (_ISSUER, 253),
        "audience": (_AUDIENCE, 64),
        "email": (_EMAIL, 254),
        "origin": (_ORIGIN, 253),
    }
    if not isinstance(config, dict) or config.keys() != rules.keys():
        raise ValueError(
            "Remote Operations requires issuer, audience, email and origin"
        )
    for name, (pattern, limit) in rules.items():
        value = config[name]
        if (
            not isinstance(value, str)
            or len(value) > limit
            or not pattern.fullmatch(value)
        ):
            raise ValueError(f"Invalid remote Operations {name}")
    return config.copy()


class _AccessKeys:
    def __init__(self, client, issuer):
        self.client = client
        self.url = issuer + "/cdn-cgi/access/certs"
        self.lock = anyio.Lock()
        self.keys = {}
        self.expires = self.retry_after = 0.0

    async def _fetch(self):
        body = bytearray()
        with anyio.fail_after(_JWKS_TIMEOUT):
            async with self.client.stream("GET", self.url) as response:
                response.raise_for_status()
                async for chunk in response.aiter_raw():
                    if len(body) + len(chunk) > _JWKS_MAX:
                        raise ValueError("Access key set exceeds limit")
                    body.extend(chunk)
        document = json.loads(body)
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list) or not 1 <= len(keys) <= 8:
            raise ValueError("Invalid Access key set")
        result = {}
        for key in keys:
            if not isinstance(key, dict):
                raise TypeError("Invalid Access key")
            if (key.get("kty"), key.get("alg"), key.get("use")) != (
                "RSA",
                "RS256",
                "sig",
            ):
                continue
            kid, modulus, exponent = (key.get(field) for field in ("kid", "n", "e"))
            if (
                not isinstance(kid, str)
                or not _KEY_ID.fullmatch(kid)
                or kid in result
                or not isinstance(modulus, str)
                or not 300 <= len(modulus) <= 700
                or not isinstance(exponent, str)
                or not 1 <= len(exponent) <= 8
            ):
                raise ValueError("Invalid Access signing key")
            public_key = jwt.PyJWK.from_dict(
                {"kty": "RSA", "n": modulus, "e": exponent}, algorithm="RS256"
            ).key
            if (
                not isinstance(public_key, RSAPublicKey)
                or not 2048 <= public_key.key_size <= 4096
            ):
                raise ValueError("Invalid Access signing key size")
            result[kid] = public_key
        if not result:
            raise ValueError("Missing Access signing keys")
        return result

    async def for_id(self, kid):
        if time.monotonic() < self.expires and kid in self.keys:
            return self.keys[kid]
        async with self.lock:
            now = time.monotonic()
            if now < self.expires and kid in self.keys:
                return self.keys[kid]
            if now >= self.retry_after:
                self.retry_after = now + _REFRESH_INTERVAL
                try:
                    keys = await self._fetch()
                except (
                    httpx.HTTPError,
                    jwt.PyJWTError,
                    TimeoutError,
                    RecursionError,
                    TypeError,
                    ValueError,
                ):
                    pass
                else:
                    self.keys, self.expires = keys, time.monotonic() + _KEY_TTL
            return self.keys.get(kid) if time.monotonic() < self.expires else None


async def _verified(request, config):
    assertions = request.headers.getlist(ASSERTION)
    if (
        len(assertions) != 1
        or len(assertions[0]) > 8192
        or not _JWT.fullmatch(assertions[0])
    ):
        return False
    token = assertions[0]
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if (
            header.get("alg") != "RS256"
            or not isinstance(kid, str)
            or not _KEY_ID.fullmatch(kid)
        ):
            return False
        key = await request.app.state.access_keys.for_id(kid)
        if key is None:
            return False
        claims = jwt.decode(
            token,
            key=key,
            algorithms=["RS256"],
            issuer=config["issuer"],
            audience=config["audience"],
            options={"require": ["exp", "iat", "iss", "aud", "sub", "type", "email"]},
        )
    except (jwt.PyJWTError, TypeError, ValueError, OverflowError, RecursionError):
        return False
    return (
        claims["aud"] in (config["audience"], [config["audience"]])
        and claims["type"] == "app"
        and bool(claims["sub"])
        and claims["email"] == config["email"]
        and type(claims["exp"]) is int
        and type(claims["iat"]) is int
        and ("nbf" not in claims or type(claims["nbf"]) is int)
    )


def create_remote(backend, config: dict) -> Starlette:
    """Create the Access origin for a separate loopback-only listener."""
    if backend.api_version != API_VERSION:
        raise ValueError("Incompatible UIF adapter")
    config = config.copy()
    drafts = (
        backend.drafts(config.pop("draft_tools")) if "draft_tools" in config else None
    )

    request_names = config.pop("request_tools", None)
    extra = config.pop("operator_tools", [])
    if (
        type(extra) is not list
        or any(type(n) is not str or n not in _OPERATOR for n in extra)
        or len(set(extra)) != len(extra)
        or (
            extra
            and (
                backend.project.get("repository") != "maldous/uif"
                or backend.project.get("enrolled") is not True
            )
        )
    ):
        raise ValueError("Invalid operator tools")
    projections = _PROJECTIONS | {n: _OPERATOR[n] for n in extra}
    config = _configuration(config)
    requests = (
        backend.requests(config, request_names) if request_names is not None else None
    )
    hosts = {config["origin"].removeprefix("https://")}
    origins = {config["origin"]}
    models = _call_models({name: backend.specs[name] for name in projections})

    def stopping():
        return app.state.stop.is_set()

    def call_admitted(actor, name, values):
        if stopping():
            raise HTTPException(503, SHUTDOWN_DETAIL)
        try:
            return backend.read(name, values)
        except tuple(REQUEST_ERRORS) as exc:
            for kind, (code, message) in REQUEST_ERRORS.items():
                if isinstance(exc, kind):
                    raise HTTPException(code, message) from None
            raise
        except Exception:  # noqa: BLE001 - Adapter errors can contain private values.
            raise HTTPException(500, "Operation failed") from None

    async def machine_actor(request: Request) -> dict | None:
        return (
            {
                "actor": "morgan",
                "human": False,
                "remote": True,
                "role": "operator",
                "scopes": sorted(models)
                + (list(drafts.names) if drafts else [])
                + (list(requests.names) if requests else []),
                **({"local_guide": True} if "ask" in models else {}),
            }
            if await _verified(request, config)
            else None
        )

    async def invoke(actor, name, args):
        if name not in models:
            raise HTTPException(403, "Operation is outside the remote MCP scope")
        try:
            values = models[name].model_validate(args).model_dump(exclude_unset=True)
        except ValidationError:
            raise HTTPException(422, "Invalid operation parameters") from None
        result = await anyio.to_thread.run_sync(
            call_admitted, actor, name, values, limiter=app.state.work
        )
        return _project(result, projections[name])

    def record(name, args):
        if stopping():
            raise RuntimeError("Stopping")
        return requests.call(name, args)

    async def invoke_request(name, args):
        return await anyio.to_thread.run_sync(
            record, name, args, limiter=app.state.work
        )

    mcp = OperationsMCP(
        models,
        machine_actor,
        invoke,
        drafts=drafts,
        requests=requests,
        invoke_request=invoke_request,
        hosts=hosts,
        origins=origins,
        max_body=MAX_BODY,
    )
    bounded = RequestLimits(mcp, hosts=hosts, origins=origins, stopping=stopping)

    @asynccontextmanager
    async def lifespan(app):
        app.state.work = anyio.CapacityLimiter(4)
        async with (
            httpx.AsyncClient(
                follow_redirects=False,
                trust_env=False,
                timeout=_JWKS_TIMEOUT,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as client,
            mcp.run(),
        ):
            app.state.access_keys = _AccessKeys(client, config["issuer"])
            yield

    app = Starlette(lifespan=lifespan)
    app.state.stop = Event()
    app.router.redirect_slashes = False
    app.router.routes.append(
        Route("/mcp", _RemoteEndpoint(bounded), methods=["POST", "GET", "DELETE"])
    )
    return app


class _RemoteEndpoint:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        client = scope.get("client")
        headers = Headers(scope=scope)
        if scope.get("raw_path", b"/mcp") != b"/mcp" or scope.get("query_string"):
            response = JSONResponse(
                {"detail": "Remote MCP path unavailable"}, status_code=404
            )
        elif not client or client[0] not in ("127.0.0.1", "::1"):
            response = JSONResponse(
                {"detail": "Remote MCP requires a loopback peer"}, status_code=403
            )
        elif len(headers.getlist(ASSERTION)) > 1:
            response = JSONResponse(
                {"detail": "Repeated request header"}, status_code=400
            )
        else:
            await self.app(scope, receive, send)
            return
        await response(scope, receive, send)
