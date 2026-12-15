"""Prepare a public, reviewable owner request locally; this performs no host action."""
import argparse
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import sys



_spec = importlib.util.spec_from_file_location("input_validation", Path(__file__).resolve().with_name("input-validation.py"))
inputs_boundary = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(inputs_boundary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--install-packages", action="store_true")
    parser.add_argument("--restrict-admin", action="store_true")
    parser.add_argument("--hardening-evidence")
    parser.add_argument("--validation", required=True, help="protected shared CLI validation record for original inputs")
    args = parser.parse_args()
    try:
        os.umask(0o077)
        if args.hardening_evidence and args.install_packages:
            raise ValueError("hardening_cannot_install_packages")
        raw = inputs_boundary.read_regular(args.inputs)
        inputs = inputs_boundary.effective(raw, args.validation)
        report = json.loads(inputs_boundary.read_regular(args.report, True))
        evidence = report["evidence_sha256"]
        if not isinstance(evidence, dict) or set(evidence) != {"cloud.json", "host.json", "websites.json"} or report["evidence"] != ["cloud.json", "host.json", "websites.json"]:
            raise ValueError("incomplete_capture")
        for name, expected in evidence.items():
            captured = inputs_boundary.read_regular(Path(args.report).parent / name, True)
            if hashlib.sha256(captured).hexdigest() != expected:
                raise ValueError("capture_mismatch")
        if hashlib.sha256(raw).hexdigest() != report["inputs_sha256"] or inputs["target"] != "existing":
            raise ValueError("input_mismatch")
        result = {"schema_version": 1, "action": "harden" if args.hardening_evidence else "install", "preflight": report,
                  **{"approved_" + name + "_sha256": report[name + "_sha256"] for name in ("source", "inputs", "target")},
                  "droplet_id": inputs["existing_droplet_id"], "overlay_cidr": inputs["overlay_cidr"], "ssh_public_key": inputs["ssh_public_key"],
                  "install_packages": args.install_packages, "restrict_admin": args.restrict_admin,
                  "hardening_evidence": json.loads(inputs_boundary.read_regular(args.hardening_evidence, True)) if args.hardening_evidence else None}
        output = Path(args.output).absolute()
        if output.resolve() != output or any((p / ".git").exists() for p in output.parents):
            raise ValueError("request_must_be_external")
        with output.open("xb") as file:
            file.write(json.dumps(result, sort_keys=True, indent=2).encode() + b"\n")
            file.flush()
            os.fsync(file.fileno())
        print('{"prepared":true,"approval_required":true}')
        return 0
    except (OSError, ValueError, KeyError, TypeError):
        print('{"prepared":false,"error":"request_preparation_failed"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())
