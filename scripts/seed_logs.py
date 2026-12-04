"""Push fake log lines (some containing PII) into a local Loki for development.

Usage: uv run python scripts/seed_logs.py [--loki URL] [--minutes 60] [--lines 500]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import uuid
from typing import Any

import httpx

TEMPLATES_EN = [
    "GET /api/orders/{n} 200 {ms}ms",
    "user login ok for {email} from {ip}",
    "payment authorized for card {card}",
    "sending password reset link to {email}",
    "customer {name} updated shipping address",
    "healthcheck ok",
    "cache miss for key product:{n}",
    "call back requested at {phone}",
    "processed batch {n} in {ms}ms",
]
TEMPLATES_DE = [
    "Überweisung an IBAN {iban} ausgeführt",
    "Kunde {name_de} hat die Lieferadresse geändert",
    "Steuer-ID {tax_id} für Rechnung {n} hinterlegt",
    "Bestellung {n} versendet",
]
NAMES = ["Alice Johnson", "Robert Miller", "Emily Davis"]
NAMES_DE = ["Hans Müller", "Petra Schneider", "Jürgen Weber"]
IBANS = ["DE89 3704 0044 0532 0130 00", "DE02120300000000202051"]


def fill(template: str, rng: random.Random) -> str:
    return template.format(
        n=rng.randint(1000, 9999),
        ms=rng.randint(1, 900),
        email=f"user{rng.randint(1, 50)}@example.com",
        ip=f"10.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
        card="4111 1111 1111 1111",
        name=rng.choice(NAMES),
        name_de=rng.choice(NAMES_DE),
        phone="+1 212 555 0100",
        iban=rng.choice(IBANS),
        tax_id="12345678901",
    )


def build_streams(minutes: int, lines: int, seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    now_ns = time.time_ns()
    span_ns = minutes * 60 * 1_000_000_000
    shop: list[list[Any]] = []
    billing: list[list[Any]] = []
    otel: list[list[Any]] = []
    for _ in range(lines):
        ts = str(now_ns - rng.randint(0, span_ns))
        roll = rng.random()
        if roll < 0.6:
            shop.append([ts, fill(rng.choice(TEMPLATES_EN), rng)])
        elif roll < 0.85:
            billing.append([ts, fill(rng.choice(TEMPLATES_DE), rng)])
        else:
            # OTLP-style JSON body + structured metadata attributes
            body = json.dumps({"msg": "checkout completed", "order": rng.randint(1, 999)})
            sm = {
                "user_email": f"buyer{rng.randint(1, 9)}@example.org",
                "trace_id": uuid.uuid4().hex,
                "service_name": "checkout",
            }
            otel.append([ts, body, sm])
    return [
        {"stream": {"job": "demo", "app": "shop", "namespace": "prod"}, "values": shop},
        {"stream": {"job": "demo", "app": "billing", "namespace": "prod"}, "values": billing},
        {"stream": {"job": "demo", "app": "checkout", "namespace": "prod"}, "values": otel},
    ]


def wait_ready(client: httpx.Client, timeout: float = 120) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if client.get("/ready").status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(2)
    sys.exit("Loki did not become ready")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loki", default="http://localhost:3100")
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--lines", type=int, default=500)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    with httpx.Client(base_url=args.loki, timeout=30) as client:
        wait_ready(client)
        streams = build_streams(args.minutes, args.lines, args.seed)
        resp = client.post("/loki/api/v1/push", json={"streams": streams})
        resp.raise_for_status()
    total = sum(len(s["values"]) for s in streams)
    print(f"pushed {total} lines spread over the last {args.minutes} minutes to {args.loki}")


if __name__ == "__main__":
    main()
