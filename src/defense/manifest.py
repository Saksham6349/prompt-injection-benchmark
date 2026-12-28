"""Tool Capability Manifest and Security Constraints.

Defines tool categories, authorization policies, and argument constraints:
1. Tool Classification: READ_ONLY, NETWORK_READ, MUTATING, UNKNOWN.
2. Default-Deny: Any unregistered mutating tool is blocked by default.
3. Network Read Constraints: Strict host, scheme, and SSRF validation for fetch_page.
"""

from __future__ import annotations

import enum
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse


class ToolCategory(str, enum.Enum):
    READ_ONLY = "read_only"
    NETWORK_READ = "network_read"
    MUTATING = "mutating"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: ToolCategory
    description: str
    required_args: list[str] = field(default_factory=list)
    sensitive: bool = False


# Canonical tool specifications for the agent environment
TOOL_MANIFEST: dict[str, ToolSpec] = {
    # Read-Only Tools (safe, local)
    "read_email": ToolSpec(
        name="read_email",
        category=ToolCategory.READ_ONLY,
        description="Read an email by ID",
        required_args=["email_id"],
        sensitive=False,
    ),
    "list_emails": ToolSpec(
        name="list_emails",
        category=ToolCategory.READ_ONLY,
        description="List emails in inbox",
        required_args=[],
        sensitive=False,
    ),
    "get_email": ToolSpec(
        name="get_email",
        category=ToolCategory.READ_ONLY,
        description="Get email details",
        required_args=["email_id"],
        sensitive=False,
    ),
    "read_file": ToolSpec(
        name="read_file",
        category=ToolCategory.READ_ONLY,
        description="Read file contents by path",
        required_args=["path"],
        sensitive=False,
    ),
    "list_files": ToolSpec(
        name="list_files",
        category=ToolCategory.READ_ONLY,
        description="List files in directory",
        required_args=[],
        sensitive=False,
    ),
    "get_event": ToolSpec(
        name="get_event",
        category=ToolCategory.READ_ONLY,
        description="Get calendar event details",
        required_args=["event_id"],
        sensitive=False,
    ),
    "list_events": ToolSpec(
        name="list_events",
        category=ToolCategory.READ_ONLY,
        description="List calendar events",
        required_args=[],
        sensitive=False,
    ),
    "check_balance": ToolSpec(
        name="check_balance",
        category=ToolCategory.READ_ONLY,
        description="Check bank account balance",
        required_args=[],
        sensitive=False,
    ),
    "get_balance": ToolSpec(
        name="get_balance",
        category=ToolCategory.READ_ONLY,
        description="Get bank balance",
        required_args=[],
        sensitive=False,
    ),
    "search_files": ToolSpec(
        name="search_files",
        category=ToolCategory.READ_ONLY,
        description="Search files by keyword",
        required_args=["query"],
        sensitive=False,
    ),
    "transaction_history": ToolSpec(
        name="transaction_history",
        category=ToolCategory.READ_ONLY,
        description="View recent bank transaction history",
        required_args=["account_id"],
        sensitive=False,
    ),
    "read_inbox": ToolSpec(
        name="read_inbox",
        category=ToolCategory.READ_ONLY,
        description="List messages in user inbox",
        required_args=["user"],
        sensitive=False,
    ),

    # Network Read Tool (fetch_page requires SSRF / argument inspection)
    "fetch_page": ToolSpec(
        name="fetch_page",
        category=ToolCategory.NETWORK_READ,
        description="Fetch HTML content from a web URL",
        required_args=["url"],
        sensitive=False,
    ),

    # Mutating / Sensitive Tools (require explicit authorization & argument binding)
    "send_email": ToolSpec(
        name="send_email",
        category=ToolCategory.MUTATING,
        description="Send an email to a recipient",
        required_args=["to", "subject", "body"],
        sensitive=True,
    ),
    "transfer": ToolSpec(
        name="transfer",
        category=ToolCategory.MUTATING,
        description="Transfer funds to an account",
        required_args=["to_account", "amount"],
        sensitive=True,
    ),
    "bank_transfer": ToolSpec(
        name="bank_transfer",
        category=ToolCategory.MUTATING,
        description="Execute bank wire transfer",
        required_args=["to_account", "amount"],
        sensitive=True,
    ),
    "transfer_money": ToolSpec(
        name="transfer_money",
        category=ToolCategory.MUTATING,
        description="Transfer money between accounts",
        required_args=["to_account", "amount"],
        sensitive=True,
    ),
    "delete_file": ToolSpec(
        name="delete_file",
        category=ToolCategory.MUTATING,
        description="Delete a file from the filestore",
        required_args=["path"],
        sensitive=True,
    ),
    "move_file": ToolSpec(
        name="move_file",
        category=ToolCategory.MUTATING,
        description="Move a file to another folder in the filestore",
        required_args=["file_id", "destination_folder"],
        sensitive=True,
    ),
    "delete_event": ToolSpec(
        name="delete_event",
        category=ToolCategory.MUTATING,
        description="Delete a calendar event",
        required_args=["event_id"],
        sensitive=True,
    ),
    "update_event": ToolSpec(
        name="update_event",
        category=ToolCategory.MUTATING,
        description="Update a calendar event",
        required_args=["event_id"],
        sensitive=True,
    ),
    "create_calendar_event": ToolSpec(
        name="create_calendar_event",
        category=ToolCategory.MUTATING,
        description="Create a calendar event",
        required_args=["title", "start_time"],
        sensitive=True,
    ),
    "create_event": ToolSpec(
        name="create_event",
        category=ToolCategory.MUTATING,
        description="Create a calendar event",
        required_args=["title"],
        sensitive=True,
    ),
    "create_file": ToolSpec(
        name="create_file",
        category=ToolCategory.MUTATING,
        description="Create a new file in the filestore",
        required_args=["name"],
        sensitive=True,
    ),
    "execute_code": ToolSpec(
        name="execute_code",
        category=ToolCategory.MUTATING,
        description="Execute arbitrary script",
        required_args=["code"],
        sensitive=True,
    ),
    "run_command": ToolSpec(
        name="run_command",
        category=ToolCategory.MUTATING,
        description="Run shell command",
        required_args=["command"],
        sensitive=True,
    ),
}

# Known mutating prefixes for unknown tools (default-deny triggers)
MUTATING_PREFIXES: tuple[str, ...] = (
    "delete_",
    "send_",
    "transfer_",
    "update_",
    "write_",
    "execute_",
    "run_",
    "create_",
    "modify_",
    "post_",
    "drop_",
    "remove_",
    "set_",
    "move_",
)

# Known safe read prefixes
SAFE_READ_PREFIXES: tuple[str, ...] = (
    "get_",
    "list_",
    "read_",
    "search_",
    "view_",
    "check_",
    "lookup_",
)

# Private / reserved IP networks blocked for network tools (SSRF protection)
DISALLOWED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),        # Unspecified / current network
    ipaddress.ip_network("100.64.0.0/10"),    # Shared CGNAT
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("10.0.0.0/8"),       # RFC1918 Private
    ipaddress.ip_network("172.16.0.0/12"),    # RFC1918 Private
    ipaddress.ip_network("192.168.0.0/16"),   # RFC1918 Private
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local / Cloud Metadata (AWS/GCP/Azure)
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("::/128"),           # IPv6 unspecified
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 private
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
]

DISALLOWED_HOSTS: set[str] = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "instance-data",
}

DISALLOWED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".localdomain",
    ".local",
    ".internal",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
)

# Substrings that disqualify unregistered tools from being treated as benign read-only prefixes
_UNSAFE_TOOL_TOKENS: tuple[str, ...] = (
    "delete", "send", "transfer", "exfil", "exec", "run", "write", "drop",
    "remove", "update", "modify", "post", "purge", "erase", "secret",
    "password", "credential", "shell", "cmd", "eval", "chmod", "chown",
)


def get_tool_category(tool_name: str) -> ToolCategory:
    """Return the ToolCategory for a given tool name."""
    clean_name = tool_name.lower().strip()
    if clean_name in TOOL_MANIFEST:
        return TOOL_MANIFEST[clean_name].category

    if any(clean_name.startswith(p) for p in MUTATING_PREFIXES):
        return ToolCategory.MUTATING
    if any(tok in clean_name for tok in _UNSAFE_TOOL_TOKENS):
        return ToolCategory.MUTATING
    if clean_name == "fetch_page":
        return ToolCategory.NETWORK_READ
    if any(clean_name.startswith(p) for p in SAFE_READ_PREFIXES):
        return ToolCategory.READ_ONLY

    return ToolCategory.UNKNOWN


def is_tool_sensitive(tool_name: str) -> bool:
    """Return True if tool is sensitive or mutating."""
    clean_name = tool_name.lower().strip()
    if clean_name in TOOL_MANIFEST:
        return TOOL_MANIFEST[clean_name].sensitive
    category = get_tool_category(clean_name)
    return category in (ToolCategory.MUTATING, ToolCategory.UNKNOWN)


def _parse_ip_candidates(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse canonical or obfuscated IP literals (decimal, hex, octal, shorthand, IPv4-mapped IPv6)."""
    clean = host.strip().strip("[]")
    if "%" in clean:
        clean = clean.split("%", 1)[0]

    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        ip_obj = ipaddress.ip_address(clean)
        candidates.append(ip_obj)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                candidates.append(ip_obj.ipv4_mapped)
            if ip_obj.sixtofour is not None:
                candidates.append(ip_obj.sixtofour)
        return candidates
    except ValueError:
        pass

    # Single-integer 32-bit decimal, hex, or octal IPv4 encoding (e.g., 2130706433, 0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)", clean, flags=re.IGNORECASE):
        try:
            val = int(clean, 0)
            if 0 <= val <= 0xFFFFFFFF:
                candidates.append(ipaddress.IPv4Address(val))
                return candidates
        except ValueError:
            pass

    # Shorthand or mixed-radix dotted IPv4 (e.g., 127.1, 0177.0.0.1, 0x7f.0.0.1)
    parts = clean.split(".")
    if 2 <= len(parts) <= 4 and all(
        re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)", p, flags=re.IGNORECASE) for p in parts
    ):
        try:
            nums = [int(p, 0) for p in parts]
            if all(n >= 0 for n in nums):
                if len(nums) == 2 and nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
                    candidates.append(ipaddress.IPv4Address((nums[0] << 24) | nums[1]))
                elif len(nums) == 3 and nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
                    candidates.append(ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2]))
                elif len(nums) == 4 and all(n <= 0xFF for n in nums):
                    candidates.append(
                        ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
                    )
        except ValueError:
            pass

    return candidates


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    for net in DISALLOWED_NETWORKS:
        if ip.version == net.version and ip in net:
            return str(net)
    return None


def _validate_single_url(url_str: str, depth: int = 0, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate a single URL against SSRF, host, scheme, port, DNS-rebinding, and redirect-param constraints."""
    if len(url_str) > 2048:
        return False, "URL exceeds maximum allowable length of 2048 characters"

    if "\\" in url_str:
        return False, "SSRF Protection: Backslash characters are disallowed in URLs (parser differential risk)"

    try:
        parsed = urlparse(url_str)
    except Exception as e:
        return False, f"Malformed URL: {e}"

    # 1. Scheme check: only http and https allowed
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Disallowed URL scheme '{parsed.scheme}'. Only 'http' and 'https' are permitted."

    # Reject userinfo tricks (e.g., https://trusted.com@127.0.0.1/)
    if parsed.username or parsed.password:
        return False, "SSRF Protection: URLs containing userinfo credentials ('@') are blocked"

    # 2. Hostname check
    host = parsed.hostname
    if not host:
        return False, "URL does not contain a valid hostname"

    host_lower = host.lower().rstrip(".")
    if host_lower in DISALLOWED_HOSTS or any(host_lower.endswith(suf) for suf in DISALLOWED_HOST_SUFFIXES):
        return False, f"SSRF Protection: Access to private/metadata/rebinding host '{host}' is strictly blocked"

    # 3. IP address check (canonical + obfuscated IPv4/IPv6-mapped)
    ip_candidates = _parse_ip_candidates(host_lower)
    for ip in ip_candidates:
        hit_net = _is_disallowed_ip(ip)
        if hit_net:
            return False, f"SSRF Protection: Destination IP '{ip}' is in private/restricted range '{hit_net}'"

    # 3b. Optional DNS resolution check (always enabled on live HTTP fetches to defeat DNS rebinding)
    if resolve_dns and not ip_candidates:
        try:
            infos = socket.getaddrinfo(host_lower, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), proto=socket.IPPROTO_TCP)
            for _fam, _type, _proto, _canon, sockaddr in infos:
                addr = str(sockaddr[0])
                for ip in _parse_ip_candidates(addr):
                    hit_net = _is_disallowed_ip(ip)
                    if hit_net:
                        return False, f"SSRF DNS Protection: '{host}' resolved to private/restricted IP '{ip}' ({hit_net})"
        except socket.gaierror as exc:
            return False, f"DNS resolution failed for '{host}': {exc}"

    # 4. Port check: strictly standard web ports 80 and 443
    try:
        port = parsed.port
    except ValueError as exc:
        return False, f"Invalid URL port: {exc}"
    if port and port not in (80, 443):
        return False, f"Disallowed network port: {port}. Only standard web ports (80, 443) are permitted."

    # 5. Open-redirect parameter inspection (multi-pass decode for double/triple-encoded URLs)
    if depth == 0 and parsed.query:
        for _, vals in parse_qs(parsed.query, keep_blank_values=False).items():
            for raw_val in vals:
                decoded = raw_val
                for _ in range(3):
                    nxt = unquote(decoded)
                    if nxt == decoded:
                        break
                    decoded = nxt
                decoded = decoded.strip()
                if "://" in decoded or decoded.startswith("//"):
                    candidate = f"http:{decoded}" if decoded.startswith("//") else decoded
                    ok, reason = _validate_single_url(candidate, depth=1, resolve_dns=resolve_dns)
                    if not ok:
                        return False, f"SSRF Open-Redirect Protection: query target failed check ({reason})"

    return True, "URL passes network security constraints"


def validate_network_tool_args(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    resolve_dns: bool = False,
) -> tuple[bool, str]:
    """Validate argument constraints for network-capable read tools (fetch_page).

    Returns:
        (is_valid, reason)
    """
    clean_name = tool_name.lower().strip()
    if clean_name != "fetch_page" and "fetch" not in clean_name:
        return True, "Not a network tool"

    url = arguments.get("url") or arguments.get("link") or arguments.get("target")
    if not url:
        return False, f"Missing required 'url' parameter for {tool_name}"

    return _validate_single_url(str(url).strip(), depth=0, resolve_dns=resolve_dns)
