import argparse
import os
import tempfile
import json
import shutil
import subprocess
import sys
import re
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument("--production", action="store_true")
parser.add_argument("--report", type=Path, default=ROOT / "var" / "security-audit.json")
args = parser.parse_args()
REPORT = args.report.resolve()
ENV = "prod" if args.production else "dev"
SCOPE = "production" if args.production else "development"
NO_DEV = ["--no-dev"] if args.production else []

COMPOSER = shutil.which("composer")
PHP = shutil.which("php")


def run(command):
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            env={**os.environ, "APP_ENV": ENV, "APP_DEBUG": "0" if args.production else "1"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300
        )
        return result.returncode, result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def check(command):
    code, _ = run(command)
    if code is None:
        return "ERROR"
    return "PASS" if code == 0 else "FAIL"


checks = {"generator": "PASS"}
advisories = []

if COMPOSER:
    code, output = run([
        COMPOSER, "audit", "--format=json", *NO_DEV
    ])

    try:
        data = json.loads(output)
        packages = data["advisories"]

        if isinstance(packages, dict):
            for package, entries in packages.items():
                for entry in entries:
                    advisory_id = (
                        entry.get("advisoryId")
                        or entry.get("cve")
                        or "UNKNOWN"
                    )

                    severity = entry.get("severity") or "unknown"

                    if severity not in (
                        "critical", "high",
                        "medium", "low", "unknown"
                    ):
                        severity = "unknown"

                    if not re.fullmatch(
                        r"[A-Za-z0-9-]{1,100}", advisory_id
                    ):
                        advisory_id = "UNKNOWN"

                    advisories.append({
                        "package": package,
                        "id": advisory_id,
                        "severity": severity
                    })

        elif packages != []:
            raise ValueError("Invalid advisories")

        checks["composer"] = (
            "PASS" if code == 0 and not advisories
            else "FAIL"
        )

    except (ValueError, KeyError, TypeError):
        checks["composer"] = "ERROR"

    checks["platform"] = check([
        COMPOSER, "check-platform-reqs", *NO_DEV
    ])

else:
    checks["composer"] = "ERROR"
    checks["platform"] = "ERROR"


if PHP:
    commands = {
        "container_dev": [
            PHP, "bin/console",
            "lint:container", "--env=dev"
        ],
        "container_prod": [
            PHP, "bin/console",
            "lint:container", "--env=prod",
            "--no-debug"
        ],
        "twig": [
            PHP, "bin/console",
            "lint:twig", "templates"
        ],
        "yaml": [
            PHP, "bin/console",
            "lint:yaml", "config"
        ]
    }

    commands.update({
        "mapping": [PHP, "bin/console", "doctrine:schema:validate", "--skip-sync"],
        "migrations": [PHP, "bin/console", "doctrine:migrations:up-to-date", "--no-interaction"],
        "schema_sync": [PHP, "bin/console", "doctrine:schema:validate", "--skip-mapping"],
        "extension": [PHP, "bin/console", "app:extension:doctor"],
        "corpus": [PHP, "bin/console", "app:security:corpus-check"],
        "passkey_readiness": [PHP, "bin/console", "app:security:passkey-check"],
        "crypto_extensions": [PHP, "-r", "exit(extension_loaded('sodium') && extension_loaded('openssl') ? 0 : 1);"],
    })
    if args.production:
        commands.pop("container_dev")
    for name, command in commands.items():
        checks[name] = check(command)

else:
    for name in (
        "container_dev", "container_prod",
        "twig", "yaml"
    ):
        checks[name] = "ERROR"


report = {
    "schema": 1,
    "scope": SCOPE,
    "date": datetime.now(timezone.utc).isoformat(),
    "checks": checks,
    "advisories": advisories
}

REPORT.parent.mkdir(parents=True, exist_ok=True)

with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=REPORT.parent, delete=False) as handle:
    temporary = Path(handle.name)
    json.dump(report, handle, indent=2)
try:
    temporary.replace(REPORT)
finally:
    temporary.unlink(missing_ok=True)

print("DATENSIS SAFE - AUDIT TECHNIQUE")
print("=" * 40)

for name, status in checks.items():
    print(f"{name}: {status}")

print(f"Alertes Composer : {len(advisories)}")
print(f"Rapport : {REPORT}")

sys.exit(
    0 if all(
        value == "PASS" for value in checks.values()
    ) and not advisories else 1
)
