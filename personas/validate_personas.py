#!/usr/bin/env python3
"""Fail when persona IDs collide, required metadata is missing, or Cowrie leaks its retired identity."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
manifest = json.loads((Path(__file__).parent / "personas.json").read_text(encoding="utf-8"))
personas = manifest["personas"]
required = {"organization", "site_id", "asset_id", "services"}
errors = []
seen_services = {}
for persona_id, persona in personas.items():
    missing = sorted(required - persona.keys())
    if missing:
        errors.append(f"{persona_id}: missing {', '.join(missing)}")
    for service in persona.get("services", []):
        if service in seen_services:
            errors.append(
                f"service {service} assigned to both {seen_services[service]} and {persona_id}"
            )
        seen_services[service] = persona_id

# Cowrie is deliberately one coherent GPU-node story. These strings belonged
# to the retired web-server persona and must never reappear in attacker-facing files.
retired = (
    "web-03",
    "Meridian Retail",
    "meridian-portal",
    "meridian.internal",
    "meridian.example",
    "portal-noreply",
    "Debian 12",
)
for path in (ROOT / "addons/cowrie/images/cowrie").rglob("*"):  # APIARY-1502
    if not path.is_file() or path.name == "README-fs.md":
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for marker in retired:
        if marker.lower() in text.lower():
            errors.append(f"{path.relative_to(ROOT)}: retired Cowrie marker {marker!r}")

# Every persona must reach the events of at least one sensor: through the persona block of
# an add-on, or written by the sensor itself.
surfaces = [*(ROOT / "addons").glob("*/addon.yaml"), *(ROOT / "addons").glob("*/images/*/main.go")]
wiring = "\n".join(path.read_text(encoding="utf-8") for path in surfaces)
for persona_id in personas:
    if persona_id not in wiring:
        errors.append(f"{persona_id}: not wired into an event/enrichment surface")
snare = ROOT / "addons/snare"
if "SNARE_TARGET" in (snare / "addon.yaml").read_text(encoding="utf-8"):
    errors.append("snare: live-site SNARE_TARGET override is not allowed")
if "portal.meridian.example" not in (snare / "images/snare/Dockerfile").read_text(encoding="utf-8"):
    errors.append("snare/Dockerfile: canonical fictional portal is missing")

if errors:
    raise SystemExit("persona validation failed:\n- " + "\n- ".join(errors))
print(f"persona validation OK: {len(personas)} personas, {len(seen_services)} services")
