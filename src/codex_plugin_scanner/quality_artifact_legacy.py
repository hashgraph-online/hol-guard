"""Legacy verification summaries for packages without the native feature."""

from .verification_case import VerificationResult

_PUBLIC_CHECK_NAMES = frozenset(
    {
        ".app.json parses",
        ".app.json shape",
        ".mcp.json optional",
        ".mcp.json parses",
        ".mcp.json shape",
        "apps optional",
        "apps registry",
        "asset size",
        "assets optional",
        "authorization server metadata",
        "bundle patch path",
        "capability enumeration",
        "Cordis apply(ctx) export",
        "discovery simulation",
        "dsh.bundle declaration",
        "interface assets",
        "interface metadata",
        "marketplace manifest parses",
        "marketplace manifest shape",
        "marketplace name",
        "marketplace optional",
        "mcp config",
        "package.json metadata",
        "plugin.json exists",
        "plugin.json parses",
        "plugin.json shape",
        "plugins listed",
        "policy metadata",
        "remote auth",
        "remote auth metadata",
        "remote destination",
        "remote list",
        "remote reachability",
        "required fields",
        "server registry",
        "skill frontmatter",
        "skill manifests",
        "skill references",
        "skills directory",
        "skills optional",
    }
)
_PUBLIC_STDIO_CHECKS = frozenset(
    {
        "stdio discovery",
        "stdio execution",
        "stdio initialize",
        "stdio launch",
        "stdio protocol",
        "stdio side effects",
    }
)


def legacy_shareable_verification(verification: VerificationResult) -> dict[str, object]:
    """Project outcomes without embedding a local verification transcript."""

    return {
        "verify_pass": verification.verify_pass,
        "workspace": ".",
        "cases": [
            {
                "component": case.component,
                "name": shareable_check_name(case.name, f"{case.component} {case.classification}"),
                "passed": case.passed,
                "message": "",
                "classification": case.classification,
            }
            for case in verification.cases
        ],
        "traces": [
            {
                "component": trace.component,
                "transport": shareable_transport(trace.transport),
                "returncode": trace.returncode,
                "timed_out": trace.timed_out,
            }
            for trace in verification.traces
        ],
    }


def shareable_check_name(name: str, fallback: str) -> str:
    if name in _PUBLIC_CHECK_NAMES:
        return name
    category, separator, _ = name.partition(":")
    return category if separator and category in _PUBLIC_STDIO_CHECKS else fallback


def shareable_transport(transport: str | None) -> str | None:
    return transport if transport in {"stdio", "streamable-http"} else None
