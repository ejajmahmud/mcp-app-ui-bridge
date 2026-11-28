"""Core MCP App UI manifest compiler, CSP builder, and postMessage JSON-RPC validator."""
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse


_URI_RE = re.compile(r"^ui://[a-z0-9][a-z0-9\-._]*/[a-z0-9][a-z0-9\-._/]*$")
_CONTROL_CHARS_RE = re.compile(r"[\r\n\x00]")
_ALLOWED_BRIDGE_METHODS = frozenset({
    "ui/initialize",
    "ui/message",
    "ui/open-link",
    "ui/update-model-context",
    "ui/notifications/size-changed",
    "tools/call",
    "resources/read",
})


class BridgePolicyError(ValueError):
    """Raised when an MCP App UI manifest, CSP directive, or JSON-RPC frame violates policy."""


@dataclass
class McpAppManifest:
    uri: str
    title: str
    allowed_tools: List[str] = field(default_factory=list)
    connect_domains: List[str] = field(default_factory=list)
    resource_domains: List[str] = field(default_factory=list)
    prefers_border: bool = True
    max_frame_bytes: int = 65536
    mime_type: str = "text/html;profile=mcp-app"

    def __post_init__(self) -> None:
        if not _URI_RE.match(self.uri):
            raise BridgePolicyError(f"Invalid ui:// resource URI: {self.uri!r}")
        if not self.title or _CONTROL_CHARS_RE.search(self.title):
            raise BridgePolicyError("Manifest title must be non-empty without control characters")
        if self.max_frame_bytes < 1024 or self.max_frame_bytes > 4_194_304:
            raise BridgePolicyError("max_frame_bytes must be between 1024 and 4194304")
        for dom in self.connect_domains + self.resource_domains:
            self._validate_origin(dom)

    @staticmethod
    def _validate_origin(origin: str) -> None:
        if _CONTROL_CHARS_RE.search(origin):
            raise BridgePolicyError(f"Origin contains invalid control chars: {origin!r}")
        parsed = urlparse(origin)
        if parsed.scheme != "https" or not parsed.netloc:
            raise BridgePolicyError(f"CSP domain must be an https origin: {origin!r}")

    def build_csp_header(self, nonce: Optional[str] = None) -> str:
        if nonce and _CONTROL_CHARS_RE.search(nonce):
            raise BridgePolicyError("CSP nonce contains control characters")
        script_src = f"'self' 'nonce-{nonce}'" if nonce else "'self'"
        connect = " ".join(["'none'"] if not self.connect_domains else ["'self'"] + sorted(set(self.connect_domains)))
        img_res = " ".join(["'self'", "data:"] + sorted(set(self.resource_domains)))
        directives = [
            "default-src 'none'",
            f"script-src {script_src}",
            "style-src 'self' 'unsafe-inline'",
            f"img-src {img_res}",
            f"connect-src {connect}",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'self'",
        ]
        return "; ".join(directives)

    def to_resource_descriptor(self) -> Dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.title,
            "mimeType": self.mime_type,
            "_meta": {
                "ui": {
                    "prefersBorder": self.prefers_border,
                    "csp": {
                        "connectDomains": list(self.connect_domains),
                        "resourceDomains": list(self.resource_domains),
                    },
                }
            },
        }


class BridgePolicyValidator:
    """Validates inbound postMessage JSON-RPC frames from sandboxed MCP App iframes."""

    def __init__(self, manifest: McpAppManifest):
        self.manifest = manifest
        self._allowed_tools: Set[str] = set(manifest.allowed_tools)

    def validate_inbound(self, frame: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(frame, dict):
            raise BridgePolicyError("JSON-RPC frame must be a dict")
        raw_bytes = len(json.dumps(frame, ensure_ascii=False).encode("utf-8"))
        if raw_bytes > self.manifest.max_frame_bytes:
            raise BridgePolicyError(f"Frame size {raw_bytes} exceeds limit {self.manifest.max_frame_bytes}")
        if frame.get("jsonrpc") != "2.0":
            raise BridgePolicyError("Frame must specify jsonrpc='2.0'")
        method = frame.get("method")
        if not isinstance(method, str) or method not in _ALLOWED_BRIDGE_METHODS:
            raise BridgePolicyError(f"Disallowed or unknown bridge method: {method!r}")
        params = frame.get("params") or {}
        if not isinstance(params, dict):
            raise BridgePolicyError("JSON-RPC params must be an object")

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or tool_name not in self._allowed_tools:
                raise BridgePolicyError(f"Tool {tool_name!r} is not declared in manifest allowed_tools")
            args = params.get("arguments", {})
            if not isinstance(args, dict):
                raise BridgePolicyError("tools/call arguments must be an object")
        elif method == "ui/open-link":
            url = params.get("url", "")
            parsed = urlparse(str(url))
            if parsed.scheme not in ("https",):
                raise BridgePolicyError("ui/open-link only permits https:// URLs")

        return {"jsonrpc": "2.0", "id": frame.get("id"), "method": method, "params": params}
