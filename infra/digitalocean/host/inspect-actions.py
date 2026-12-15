"""Reject destructive or target-mismatched saved Terraform plans/Pulumi previews."""
import argparse
import importlib.util
from pathlib import Path
import hashlib
from collections import Counter
import json
import re
import sys


class Unsafe(Exception):
    pass


_spec = importlib.util.spec_from_file_location("input_validation", Path(__file__).resolve().with_name("input-validation.py"))
inputs_boundary = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(inputs_boundary)


def preview_steps(value):
    if not isinstance(value, dict) or not isinstance(value.get("steps"), list):
        raise Unsafe("unknown_preview_shape")
    for step in value["steps"]:
        if not isinstance(step, dict) or any(k in step and not isinstance(step[k], dict) for k in ("newState", "oldState")):
            raise Unsafe("unknown_preview_state")
    return value["steps"]


def inspect(value, engine, target, recorded_target):
    if target not in ("new", "existing") or target != recorded_target:
        raise Unsafe("target_state_mismatch")
    managed = 0
    if engine == "terraform":
        if not isinstance(value, dict) or "format_version" not in value or "planned_values" not in value:
            raise Unsafe("unknown_plan_shape")
        if not isinstance(value["format_version"], str) or not re.fullmatch(r"1\.[0-9]+", value["format_version"]):
            raise Unsafe("unsupported_plan_format")
        if value.get("complete") is not True:
            raise Unsafe("incomplete_plan_inventory")
        variables = value.get("variables")
        if not isinstance(variables, dict) or not isinstance(variables.get("target"), dict):
            raise Unsafe("unknown_plan_variables")
        if variables["target"].get("value") != target:
            raise Unsafe("artifact_target_mismatch")
        if not isinstance(value["planned_values"], dict) or not isinstance(value["planned_values"].get("root_module"), dict) or not isinstance(value.get("resource_changes", []), list):
            raise Unsafe("unknown_plan_shape")
        outputs = value.get("output_changes", {})
        if not isinstance(outputs, dict):
            raise Unsafe("unknown_output_changes")
        for name, change in outputs.items():
            if (not isinstance(name, str) or not name or not isinstance(change, dict)
                    or change.get("actions") not in (["no-op"], ["create"], ["update"])):
                raise Unsafe("delete_replace_or_unknown_output_action")
        for change in value.get("resource_changes", []):
            if change["mode"] not in ("managed", "data"):
                raise Unsafe("unknown_resource_mode")
            actions = change["change"]["actions"]
            if actions not in (["no-op"], ["read"], ["create"], ["update"]):
                raise Unsafe("delete_replace_or_unknown_action")
            if change["mode"] == "managed":
                managed += 1
                if target == "existing":
                    raise Unsafe("existing_target_has_managed_resources")
        def resources(module):
            if not isinstance(module, dict) or not isinstance(module.get("resources", []), list) or not isinstance(module.get("child_modules", []), list):
                raise Unsafe("unknown_module_shape")
            entries = module.get("resources", [])
            if any(not isinstance(r, dict) or r.get("mode") not in ("data", "managed") or not isinstance(r.get("type"), str) for r in entries):
                raise Unsafe("unknown_resource_shape")
            return entries + [r for child in module.get("child_modules", []) for r in resources(child)]
        planned = resources(value["planned_values"]["root_module"])
        if target == "existing" and any(r["mode"] == "managed" for r in planned):
            raise Unsafe("existing_state_owns_resources")
    elif engine == "pulumi":
        preview_steps(value)
        summary = value.get("changeSummary")
        if not isinstance(summary, dict) or not summary or any(type(n) is not int or n < 0 for n in summary.values()):
            raise Unsafe("missing_preview_inventory")
        counts = Counter(step.get("op") for step in value["steps"])
        if dict(counts) != {op: n for op, n in summary.items() if n} or value.get("maybeCorrupt") is True:
            raise Unsafe("incomplete_preview_inventory")
        urns = [step.get("urn") for step in value["steps"]]
        if any(not isinstance(urn, str) or not urn.startswith("urn:pulumi:") for urn in urns) or len(set(urns)) != len(urns):
            raise Unsafe("invalid_preview_inventory")
        for step in value["steps"]:
            op = step["op"]
            if op not in ("same", "read", "create", "update") or "replacement" in op:
                raise Unsafe("delete_replace_or_unknown_operation")
            kind = step.get("type") or step.get("newState", {}).get("type") or step.get("oldState", {}).get("type")
            if not isinstance(kind, str) or not kind:
                raise Unsafe("missing_resource_type")
            if kind != "pulumi:pulumi:Stack" and not kind.startswith("pulumi:providers:"):
                managed += 1
                if target == "existing":
                    raise Unsafe("existing_target_has_managed_resources")
    else:
        raise Unsafe("unknown_engine")
    return {"safe_actions": True, "managed_entries": managed, "approval_required": True}



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("terraform", "pulumi"), required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--recorded-target", required=True)
    parser.add_argument("--approval-record")
    parser.add_argument("--inputs", required=True)
    parser.add_argument("file")
    parser.add_argument("--validation", required=True, help="protected shared CLI validation record for original inputs")
    args = parser.parse_args()
    try:
        raw = inputs_boundary.read_regular(args.file, True)
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise Unsafe("unknown_artifact_shape")
        inputs_raw = inputs_boundary.read_regular(args.inputs)
        inputs = inputs_boundary.effective(inputs_raw, args.validation)
        if inputs["target"] != args.target:
            raise Unsafe("effective_target_mismatch")
        if args.engine == "terraform":
            if value.get("variables") != {key: {"value": item} for key, item in inputs.items()}:
                raise Unsafe("effective_plan_mismatch")
        if args.engine == "pulumi":
            if not args.approval_record:
                raise Unsafe("approved_capture_binding_required")
            binding = json.loads(inputs_boundary.read_regular(args.approval_record))
            stack = [step for step in preview_steps(value) if (step.get("newState") or step.get("oldState") or {}).get("type") == "pulumi:pulumi:Stack"]
            if (binding["target"] != args.recorded_target
                    or binding["inputs_sha256"] != hashlib.sha256(inputs_raw).hexdigest()
                    or binding["artifact_sha256"] != hashlib.sha256(raw).hexdigest()
                    or len(stack) != 1 or stack[0]["urn"] != binding["stack_urn"]):
                raise Unsafe("approved_capture_mismatch")
        print(json.dumps(inspect(value, args.engine, args.target, args.recorded_target)))
        return 0
    except (Unsafe, OSError, ValueError, KeyError, TypeError):
        print('{"safe_actions":false,"error":"inspection_blocked"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())
