
import asyncio
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

import websockets


def analyze_url(url):
    threats = []
    score = 0

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        threats.append({
            "type": "Invalid URL",
            "details": "The entered URL is not correctly formatted.",
            "severity": "high"
        })
        score += 70

    else:
        if parsed.scheme == "http":
            threats.append({
                "type": "Unencrypted Connection",
                "details": "The URL does not use HTTPS.",
                "severity": "medium"
            })
            score += 20

        if re.search(r"@|%40", parsed.netloc):
            threats.append({
                "type": "Suspicious URL Structure",
                "details": "The URL contains an unusual user-information pattern.",
                "severity": "high"
            })
            score += 40

        if re.search(r"(login|verify|account|secure|password)", parsed.netloc, re.I):
            threats.append({
                "type": "Suspicious Domain Keywords",
                "details": "The domain contains keywords sometimes used in phishing.",
                "severity": "medium"
            })
            score += 25

        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", parsed.hostname or ""):
            threats.append({
                "type": "IP Address Host",
                "details": "The URL uses an IP address instead of a domain name.",
                "severity": "medium"
            })
            score += 20

    score = min(score, 100)

    if score >= 70:
        risk = "Critical"
    elif score >= 40:
        risk = "High"
    elif score >= 20:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "risk_level": risk,
        "risk_score": score,
        "threats": threats,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


def analyze_js(code):
    threats = []
    score = 0

    patterns = [
        ("eval()", r"\beval\s*\(", "high", 30),
        ("document.write()", r"\bdocument\.write\s*\(", "medium", 15),
        ("Dynamic Function", r"\bnew\s+Function\s*\(", "high", 25),
        ("Suspicious HTML Injection", r"\.innerHTML\s*=", "medium", 20),
        ("Base64 Decoding", r"\batob\s*\(", "medium", 15),
        ("External Script Loading", r"createElement\s*\(\s*['\"]script", "medium", 15),
    ]

    for name, pattern, severity, points in patterns:
        if re.search(pattern, code, re.I):
            threats.append({
                "type": name,
                "details": f"Potentially risky JavaScript pattern detected: {name}",
                "severity": severity
            })
            score += points

    obfuscation = 0

    if len(code) > 0:
        long_lines = sum(1 for line in code.splitlines() if len(line) > 300)
        encoded_strings = len(re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", code))
        obfuscation = min(100, long_lines * 20 + encoded_strings * 20)

    score = min(score, 100)

    return {
        "risk_score": score,
        "code_length": len(code),
        "obfuscation_score": float(obfuscation),
        "threats": threats
    }


async def handler(websocket):
    print("Client connected")

    try:
        async for message in websocket:
            try:
                request = json.loads(message)
                request_type = request.get("type")

                if request_type == "analyze_url":
                    result = analyze_url(request.get("url", ""))

                    response = {
                        "type": "url_analysis",
                        "data": result
                    }

                elif request_type == "analyze_js":
                    result = analyze_js(request.get("code", ""))

                    response = {
                        "type": "js_analysis",
                        "data": result
                    }

                else:
                    response = {
                        "type": "error",
                        "message": "Unknown request type"
                    }

                await websocket.send(json.dumps(response))

            except (json.JSONDecodeError, TypeError):
                await websocket.send(json.dumps({
                    "type": "error",
                    "message": "Invalid request"
                }))

    except websockets.exceptions.ConnectionClosed:
        print("Client disconnected")


async def main():
    async with websockets.serve(handler, "localhost", 8765):
        print("Web Artifact Analyzer backend running")
        print("WebSocket: ws://localhost:8765")
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
