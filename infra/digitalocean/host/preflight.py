"""GET-only cloud inspection and fixed read-only SSH probe; protected evidence only."""
import argparse
import datetime
import functools
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

HOST = Path(__file__).resolve().parent
BASE = "https://api.digitalocean.com"
ANY_IPV4 = ipaddress.ip_network("0.0.0.0/0")


class Blocked(Exception):
    pass


_spec = importlib.util.spec_from_file_location("input_validation", Path(__file__).resolve().with_name("input-validation.py"))
inputs_boundary = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(inputs_boundary)


def object_value(value):
    if not isinstance(value, dict):
        raise Blocked("malformed_cloud_object")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Blocked("redirect_blocked")


class Cloud:
    def __init__(self, token):
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))

    def get(self, path):
        if not re.fullmatch(r"/v2/(droplets/[1-9][0-9]*(/backups/policy)?|firewalls\?page=[1-9][0-9]*&per_page=200)", path):
            raise Blocked("unexpected_api_path")
        request = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer " + self.token}, method="GET")
        try:
            with self.opener.open(request, timeout=20) as response:
                raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise Blocked("cloud_response_too_large")
            return json.loads(raw)
        except (OSError, ValueError, http.client.HTTPException):
            raise Blocked("cloud_read_failed") from None

    def firewalls(self):
        result, seen = [], set()
        for page in range(1, 10001):
            data = self.get(f"/v2/firewalls?page={page}&per_page=200")
            data = object_value(data)
            batch = data["firewalls"]
            if not isinstance(batch, list) or any(not isinstance(item, dict) for item in batch):
                raise Blocked("malformed_firewall_inventory")
            for item in batch:
                if item["id"] in seen:
                    raise Blocked("duplicate_firewall_page")
                seen.add(item["id"])
                result.append(item)
            next_url = object_value(object_value(data.get("links", {})).get("pages", {})).get("next")
            if next_url is not None and not isinstance(next_url, str):
                raise Blocked("unknown_pagination")
            if not next_url:
                if data["meta"]["total"] != len(result):
                    raise Blocked("incomplete_firewall_enumeration")
                return result
            parsed = urllib.parse.urlsplit(next_url)
            query = urllib.parse.parse_qs(parsed.query)
            if (parsed.scheme != "https" or parsed.netloc != "api.digitalocean.com" or parsed.path != "/v2/firewalls"
                    or parsed.fragment or query != {"page": [str(page+1)], "per_page": ["200"]} or not batch):
                raise Blocked("unknown_pagination")
        raise Blocked("too_many_pages")


def complete_health(response):
    lengths = response.headers.get_all("Content-Length", [])
    transfer = response.headers.get_all("Transfer-Encoding", [])
    if (len(lengths) > 1 or len(transfer) > 1 or lengths and transfer
            or transfer and transfer[0].strip().lower() != "chunked"):
        return False
    declared = None
    if lengths:
        if not re.fullmatch(r"[0-9]+", lengths[0]) or len(lengths[0]) > 5:
            return False
        declared = int(lengths[0])
        if declared > 65536:
            return False
    size = 0
    while size <= 65536:
        body = response.read(65537 - size)
        size += len(body)
        if not body:
            return size <= 65536 and (declared is None or size == declared) and 200 <= response.status < 300
    return False


def covers_udp(rule):
    rule = object_value(rule)
    if set(rule) - {"protocol", "ports", "sources", "action"} or rule.get("action", "allow") != "allow":
        raise Blocked("unknown_firewall_semantics")
    if rule["protocol"] not in ("udp", "tcp", "icmp"):
        raise Blocked("unknown_firewall_protocol")
    sources = object_value(rule["sources"])
    if set(sources) - {"addresses", "tags", "droplet_ids", "load_balancer_uids", "kubernetes_ids"}:
        raise Blocked("unknown_firewall_sources")
    addresses_raw = sources.get("addresses", [])
    if not isinstance(addresses_raw, list) or any(not isinstance(value, str) for value in addresses_raw):
        raise Blocked("malformed_firewall_addresses")
    ports = rule.get("ports", "")
    if rule["protocol"] == "icmp":
        return False
    if ports == "0":  # Pinned API all-ports representation; never infer empty means all.
        covered = True
    elif re.fullmatch(r"[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?", ports):
        bounds = [int(n) for n in ports.split("-")]
        low, high = bounds[0], bounds[-1]
        if not 1 <= low <= high <= 65535:
            raise Blocked("unknown_firewall_ports")
        covered = low <= 51820 <= high
    else:
        raise Blocked("unknown_firewall_ports")
    addresses = [ipaddress.ip_network(cidr, strict=True) for cidr in addresses_raw]
    ipv4 = [network for network in addresses if network.version == 4]
    return rule["protocol"] == "udp" and covered and list(ipaddress.collapse_addresses(ipv4)) == [ANY_IPV4]


def inspect_cloud(cloud, droplet_id, intended):
    droplet = object_value(cloud.get(f"/v2/droplets/{droplet_id}")["droplet"])
    if str(droplet["id"]) != droplet_id or droplet["status"] != "active":
        raise Blocked("droplet_identity_or_state")
    if not isinstance(droplet.get("tags"), list) or any(not isinstance(tag, str) for tag in droplet["tags"]):
        raise Blocked("malformed_droplet_tags")
    if not isinstance(droplet.get("features"), list) or any(not isinstance(value, str) for value in droplet["features"]):
        raise Blocked("malformed_droplet_features")
    policy = object_value(cloud.get(f"/v2/droplets/{droplet_id}/backups/policy")["policy"])
    schedule = object_value(policy.get("backup_policy", {}))
    firewalls = cloud.firewalls()
    if not isinstance(firewalls, list) or any(not isinstance(item, dict) for item in firewalls):
        raise Blocked("malformed_firewall_inventory")
    for firewall in firewalls:
        if "tags" in firewall and firewall["tags"] is None:
            firewall["tags"] = []
        for field in ("droplet_ids", "inbound_rules"):
            if firewall[field] is None:
                firewall[field] = []
            if not isinstance(firewall[field], list):
                raise Blocked("malformed_firewall_inventory")
    if any(not isinstance(f["tags"], list) or any(not isinstance(tag, str) for tag in f["tags"]) or any(type(value) is not int or value <= 0 for value in f["droplet_ids"]) for f in firewalls):
        raise Blocked("malformed_firewall_tags")
    applicable = [f for f in firewalls if int(droplet_id) in f["droplet_ids"] or set(droplet["tags"]).intersection(f["tags"]) ]
    selected = [f for f in applicable if f["id"] == intended]
    # Inspect every inbound rule; unsupported semantics block even if a different rule covers UDP.
    coverage = {f["id"]: [covers_udp(rule) for rule in f["inbound_rules"]] for f in applicable}
    checks = {"intended_firewall_applies": len(selected) == 1,
              "udp_covered": len(selected) == 1 and selected[0].get("status") == "succeeded" and selected[0].get("pending_changes") == [] and any(coverage[intended]),
              "weekly_backups": "backups" in droplet["features"] and str(policy.get("droplet_id")) == droplet_id and policy.get("backup_enabled") is True and schedule.get("plan") == "weekly" and schedule.get("weekday") in ("SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT") and type(schedule.get("hour")) is int and schedule["hour"] in (0, 4, 8, 12, 16, 20)}
    return {"droplet": droplet, "backup_policy": policy, "firewalls": firewalls, "applicable": applicable}, checks


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def source_digest(directory=HOST):
    return load_probe().source_fingerprint(directory)


def owner_directory(path):
    path = Path(path).absolute()
    if path.resolve() != path or any((parent / ".git").exists() for parent in (path, *path.parents)):
        raise Blocked("evidence_must_be_external_real_path")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise Blocked("evidence_directory_permissions")
    return path


def capture_fresh(start):
    age = (datetime.datetime.now(datetime.timezone.utc) - start).total_seconds()
    if not 0 <= age <= 1800:
        raise Blocked("capture_expired")


def protected_write(directory, name, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode() + b"\n"
    fd, temp = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        if name == "report.json" and value.get("passed") is True:
            capture_fresh(datetime.datetime.fromisoformat(value["timestamp"]))
        os.link(temp, directory / name)  # Exclusive publication; an earlier capture is immutable.
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


# Runs as the fresh SSH identity before privilege elevation; emits one public fact.
OWNER_GRANT_PROBE = """import subprocess
try:
    r = subprocess.run(["/usr/bin/sudo", "-n", "-l"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, check=False)
    allowed = r.returncode == 0 and len(r.stdout) <= 65536 and any(line.strip() in ("(ALL) NOPASSWD: ALL", "(ALL : ALL) NOPASSWD: ALL", "(root) NOPASSWD: ALL") for line in r.stdout.decode("utf-8").splitlines())
except (OSError, UnicodeError, subprocess.SubprocessError):
    allowed = False
print("full" if allowed else "unknown")
"""


def host_probe(target):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*", target):
        raise Blocked("invalid_ssh_target")
    # Require a fresh public-key owner connection; keep approved SSH routing and host trust.
    result = subprocess.run(["/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no",
                             "-o", "PreferredAuthentications=publickey", "-o", "PubkeyAuthentication=yes",
                             "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                             "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "--", target,
                             "/usr/bin/id -u; /usr/bin/id -un; printf '%s\\n' \"$SSH_CONNECTION\"; /usr/bin/python3 -I -c " + shlex.quote(OWNER_GRANT_PROBE) + "; exec /usr/bin/sudo -n /usr/bin/python3 -I -"],
                            input=(HOST / "host-probe.py").read_bytes(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=180, check=False,
                            env={k: v for k, v in os.environ.items() if k != "DIGITALOCEAN_TOKEN"})
    if result.returncode or len(result.stdout) > 16 * 1024 * 1024:
        raise Blocked("host_probe_failed")
    uid, user, connection, grant, raw = result.stdout.split(b"\n", 4)
    host = json.loads(raw)
    host["owner_identity"] = {"uid": int(uid), "user": user.decode("ascii")}
    host["ssh_context"] = load_probe().connection_context(user.decode("ascii"), connection.decode("ascii"))
    host["owner_nonroot_key_login"] = (uid.isdigit() and int(uid) > 0 and user not in (b"root", b"latchlane-admin")
                                        and (not host["admin"]["present"] or int(uid) != host["admin"]["uid"])
                                        and host.get("probe_uid") == 0 and grant == b"full")
    host["recovery_key_login"] = (host["owner_nonroot_key_login"] or
                                  uid == b"0" and user == b"root" and host.get("probe_uid") == 0)
    return host


@functools.cache
def load_probe():
    spec = importlib.util.spec_from_file_location("probe", HOST / "host-probe.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module



def website_target(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or any(c.isspace() or ord(c) < 32 for c in url)
            or "\\" in url):
        raise Blocked("invalid_website_url")
    port = parsed.port  # Raises ValueError for malformed/out-of-range ports.
    if port == 0 or parsed.netloc.endswith(":"):
        raise Blocked("invalid_website_port")
    return (parsed.scheme, parsed.hostname.lower(), port or (443 if parsed.scheme == "https" else 80),
            parsed.path or "/", parsed.query)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hub-ssh", "droplet-id", "firewall-id", "inputs", "evidence-dir"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--website-url", action="append", default=[],
                        help="two distinct canonical health targets; direct 2xx required, redirects fail")
    parser.add_argument("--summary-only", action="store_true")
    parser.add_argument("--validation", required=True, help="protected shared CLI validation record for original inputs")
    args = parser.parse_args()
    directory, raw, stage = None, b"", "input_validation"
    try:
        started = datetime.datetime.now(datetime.timezone.utc)
        os.umask(0o077)
        directory = owner_directory(args.evidence_dir)
        if any(directory.iterdir()):
            directory = None
            raise Blocked("fresh_evidence_directory_required")
        # Exclusive claim also serializes concurrent invocations of an empty path.
        claimed = directory
        directory = None
        with (claimed / ".capture").open("xb") as marker:
            marker.write(b"latchlane-preflight-v1\n")
            marker.flush()
            os.fsync(marker.fileno())
        directory = claimed
        if not re.fullmatch(r"[1-9][0-9]{0,9}", args.droplet_id) or int(args.droplet_id) > 2147483647 or not re.fullmatch(r"[A-Za-z0-9-]+", args.firewall_id):
            raise Blocked("invalid_cloud_identity")
        raw = inputs_boundary.read_regular(args.inputs)
        inputs = inputs_boundary.effective(raw, args.validation)
        if inputs["target"] != "existing" or inputs["existing_droplet_id"] != args.droplet_id:
            raise Blocked("input_target_mismatch")
        stage = "website_url_validation"
        targets = [website_target(url) for url in args.website_url]
        if len(targets) != 2 or len(set(targets)) != 2:
            raise Blocked("distinct_website_targets_required")
        token = os.environ.get("DIGITALOCEAN_TOKEN", "")
        if not token:
            raise Blocked("read_only_cloud_credential_required")
        stage = "cloud_inspection"
        cloud, cloud_checks = inspect_cloud(Cloud(token), args.droplet_id, args.firewall_id)
        stage = "host_inspection"
        host = host_probe(args.hub_ssh)
        checks = {**cloud_checks, **load_probe().assess(host, inputs["overlay_cidr"], args.droplet_id)}
        checks["owner_recovery"] = host["recovery_key_login"]
        stage = "website_health"
        health = []
        for url in args.website_url:
            try:
                with urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({})).open(urllib.request.Request(url, method="GET"), timeout=10) as response:
                    health.append(complete_health(response))
            except (OSError, Blocked, http.client.HTTPException):
                health.append(False)
        checks["website_health"] = len(health) == 2 and all(health)
        capture_fresh(started)
        report = {"schema_version": 1, "timestamp": started.isoformat(),
                  "source_sha256": source_digest(), "inputs_sha256": digest(raw),
                  "target_sha256": load_probe().target_fingerprint(args.droplet_id, host["machine_hash"]),
                  "policy_sha256": load_probe().policy_fingerprint(inputs["overlay_cidr"], inputs["ssh_public_key"]),
                  "owner_identity": host["owner_identity"], "ssh_context": host["ssh_context"],
                  "recovery_key_login": host["recovery_key_login"], "owner_nonroot_key_login": host["owner_nonroot_key_login"],
                  "checks": checks, "passed": all(checks.values()), "ssh_hardening": "pending_fresh_admin_owner_and_two_site_deployments",
                  "evidence": ["cloud.json", "host.json", "websites.json"]}
        protected_write(directory, "cloud.json", cloud)
        protected_write(directory, "host.json", host)
        protected_write(directory, "websites.json", {"urls": args.website_url, "healthy": health})
        report["evidence_sha256"] = {name: digest((directory / name).read_bytes()) for name in report["evidence"]}
        protected_write(directory, "report.json", report)  # Complete manifest is published last.
        # Same public, identifier-free output regardless of --summary-only.
        print(json.dumps({"passed": report["passed"], "checks": len(checks), "blocked": sum(not v for v in checks.values()), "ssh_hardening_pending": True}))
        return 0 if report["passed"] else 1
    except (Blocked, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, http.client.HTTPException):
        if directory is not None:
            try:
                protected_write(directory, "report.json", {
                    "schema_version": 1, "timestamp": started.isoformat(),
                    "source_sha256": source_digest(), "inputs_sha256": digest(raw), "target_sha256": "",
                    "passed": False, "checks": {"inspection_complete": False}, "blocked_stage": stage,
                    "ssh_hardening": "pending", "evidence": []})
            except (Blocked, OSError, ValueError, http.client.HTTPException):
                pass
        print('{"passed":false,"error":"preflight_blocked"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())
