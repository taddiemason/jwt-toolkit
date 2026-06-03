import json
import time
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from .utils import b64url_decode, decode_token

console = Console()


def _ts(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def decode_and_print(token: str) -> tuple[dict, dict]:
    header, payload, sig = decode_token(token)

    # --- Header ---
    console.print(Panel(
        json.dumps(header, indent=2),
        title="[bold cyan]Header[/bold cyan]",
        border_style="cyan",
    ))

    # --- Payload with inline annotations ---
    payload_lines = json.dumps(payload, indent=2).splitlines()
    annotated = []
    for line in payload_lines:
        key = line.strip().lstrip('"').split('"')[0]
        if key == 'exp' and 'exp' in payload:
            ts = payload['exp']
            expired = time.time() > ts
            color = 'red' if expired else 'green'
            label = 'EXPIRED' if expired else 'valid'
            annotated.append(f"{line}  [dim]# [{color}]{label}[/{color}] - {_ts(ts)}[/dim]")
        elif key in ('iat', 'nbf') and key in payload:
            annotated.append(f"{line}  [dim]# {_ts(payload[key])}[/dim]")
        else:
            annotated.append(line)
    console.print(Panel(
        "\n".join(annotated),
        title="[bold green]Payload[/bold green]",
        border_style="green",
    ))

    # --- Signature ---
    sig_bytes = b64url_decode(sig) if sig else b""
    sig_preview = sig[:48] + ('...' if len(sig) > 48 else '')
    console.print(Panel(
        f"[dim]Base64url:[/dim] {sig_preview}\n[dim]Bytes:[/dim]    {len(sig_bytes)}",
        title="[bold yellow]Signature[/bold yellow]",
        border_style="yellow",
    ))

    return header, payload


def scan(token: str) -> list[dict[str, Any]]:
    """Return a list of vulnerability findings without printing anything."""
    header, payload, sig = decode_token(token)
    findings: list[dict[str, Any]] = []
    alg = header.get('alg', '').upper()

    if alg == 'NONE' or not sig:
        findings.append({
            "severity": "CRITICAL",
            "title": "Algorithm is 'none' / empty signature",
            "detail": "Token carries no signature - trivially forgeable by any attacker.",
        })

    if alg in ('HS256', 'HS384', 'HS512'):
        findings.append({
            "severity": "INFO",
            "title": f"Symmetric algorithm ({alg})",
            "detail": (
                "Vulnerable to secret brute-force (try: brute --wordlist rockyou.txt). "
                "Also try RS256->HS256 confusion if the server ever issues RS256 tokens."
            ),
        })

    if alg in ('RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512'):
        findings.append({
            "severity": "INFO",
            "title": f"Asymmetric algorithm ({alg})",
            "detail": "Try RS256->HS256 confusion with the server's public key (rs256-hs256 --public-key key.pem).",
        })

    if 'exp' not in payload:
        findings.append({
            "severity": "HIGH",
            "title": "Missing 'exp' claim",
            "detail": "Token never expires - a stolen token remains valid indefinitely.",
        })
    elif time.time() > payload['exp']:
        findings.append({
            "severity": "MEDIUM",
            "title": "Token is expired",
            "detail": f"Expired at {_ts(payload['exp'])}. Server may still accept it if expiry is not enforced.",
        })

    if 'kid' in header:
        kid_val = str(header['kid'])
        findings.append({
            "severity": "INFO",
            "title": f"'kid' header present: {kid_val[:50]}",
            "detail": "Try kid SQL injection and path traversal payloads (kid-inject command).",
        })

    if not findings:
        findings.append({
            "severity": "INFO",
            "title": "No obvious structural issues",
            "detail": "Try brute-forcing the secret or algorithm confusion attacks.",
        })

    return findings
