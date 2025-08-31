import yaml
import ipaddress
import re

def load_rules(path):
    if not path:
        return None
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}

def _cidr_match(ip, cidrs):
    for c in cidrs or []:
        if ipaddress.ip_address(ip) in ipaddress.ip_network(c, strict=False):
            return True
    return False

def evaluate_rules(rec, rules):
    hits = []
    if not rules:
        return hits

    # Block/alert on ports
    bad_ports = set(rules.get("bad_ports", []))
    if rec.get("dport") in bad_ports or rec.get("sport") in bad_ports:
        hits.append({"rule": "bad_port", "port": rec.get("dport") or rec.get("sport")})

    # IP lists / CIDRs
    if _cidr_match(rec["src"], rules.get("malicious_cidrs", [])) or _cidr_match(rec["dst"], rules.get("malicious_cidrs", [])):
        hits.append({"rule": "malicious_cidr"})

    # Protocol allow/deny
    deny_proto = set(rules.get("deny_proto", []))
    if rec["proto"] in deny_proto:
        hits.append({"rule": "deny_proto", "proto": rec["proto"]})

    # Size thresholds
    max_len = rules.get("max_len", None)
    if max_len is not None and rec["len"] > max_len:
        hits.append({"rule": "exceeds_max_len", "len": rec["len"], "max": max_len})

    # Payload keyword (requires external parsing in caller; here we only have payload_len)
    # This placeholder keeps API open.
    return hits
