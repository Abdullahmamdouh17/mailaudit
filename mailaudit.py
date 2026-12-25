#!/usr/bin/env python3
"""
mailaudit - SPF, DKIM and DMARC audit for a domain.

Answers one question in plain language: can someone else send mail as this
domain? It reads the DNS records over DNS-over-HTTPS (no local resolver
needed), checks them against the failure modes that matter, and gives a
verdict per mechanism plus one overall verdict.

No third-party dependencies: Python 3.8+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request

DOH = "https://dns.google/resolve?name={name}&type={rtype}"
UA = "mailaudit/1.0"
COMMON_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "s1", "s2",
                    "dkim", "mandrill", "amazonses", "sendgrid", "mailchimp", "zoho"]


def query(name: str, rtype: str, timeout: int = 15) -> list[str]:
    url = DOH.format(name=urllib.parse.quote(name), rtype=rtype)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        print(f"[!] DNS query for {name} {rtype} failed: {exc}", file=sys.stderr)
        return []
    return [a["data"].strip('"') for a in data.get("Answer", []) if a.get("type") == 16]


def audit_spf(records: list[str]) -> dict:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return {"status": "missing", "record": "", "verdict": "anyone can forge this domain"}
    if len(spf) > 1:
        return {"status": "multiple", "record": " | ".join(spf),
                "verdict": "more than one SPF record is a permanent error (permerror), receivers treat it as no SPF"}
    rec = spf[0]
    tokens = rec.split()
    if "+all" in tokens:
        v = "every host on the internet may send as this domain"
        status = "open"
    elif "?all" in tokens:
        v = "neutral (~all missing, ?all present): receivers are told not to judge"
        status = "weak"
    elif "~all" in tokens:
        v = "soft fail: forgeries are marked but still delivered"
        status = "soft"
    elif "-all" in tokens:
        v = "hard fail: forgeries are rejected"
        status = "strict"
    else:
        v = "no all mechanism: the policy is incomplete"
        status = "incomplete"
    if rec.count("lookup") > 10:
        v += "; more than 10 DNS lookups causes permerror"
    return {"status": status, "record": rec, "verdict": v}


def audit_dmarc(domain: str) -> dict:
    records = query(f"_dmarc.{domain}", "TXT")
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return {"status": "missing", "record": "", "verdict": "no DMARC: receivers have no instruction, spoofed mail lands in the inbox"}
    rec = dmarc[0]
    policy = "none"
    for part in rec.split(";"):
        part = part.strip()
        if part.lower().startswith("p="):
            policy = part.split("=", 1)[1].strip().lower()
    verdict = {
        "none": "p=none is monitor only: nothing is blocked",
        "quarantine": "p=quarantine: forgeries go to spam",
        "reject": "p=reject: forgeries are rejected",
    }.get(policy, f"unknown policy {policy!r}")
    return {"status": policy, "record": rec, "verdict": verdict}


def audit_dkim(domain: str, selectors: list[str]) -> dict:
    found = []
    for sel in selectors:
        for rtype in ("TXT",):
            recs = query(f"{sel}._domainkey.{domain}", rtype)
            keys = [r for r in recs if "p=" in r]
            if keys:
                if "p=;" in keys[0] or keys[0].rstrip().endswith("p="):
                    found.append((sel, "key revoked (p= empty)"))
                else:
                    found.append((sel, "key present"))
    if not found:
        return {"status": "not found", "record": "", "verdict": "no DKIM key under the common selectors (it may exist under a custom one)"}
    live = [sel for sel, state in found if state == "key present"]
    record = ", ".join(f"{s}: {v}" for s, v in found)
    if not live:
        return {"status": "revoked", "record": record,
                "verdict": "every key found is revoked (p= empty), so nothing can be signed: DKIM is not in use here"}
    return {"status": "present", "record": record,
            "verdict": f"{len(live)} live signing key(s); DKIM survives forwarding less well than SPF alignment"}


def overall(spf: dict, dmarc: dict, dkim: dict) -> str:
    if spf["status"] in ("missing", "open", "multiple") and dmarc["status"] == "missing":
        return "SPOOFABLE"
    if dmarc["status"] == "none" or spf["status"] in ("open", "weak"):
        return "WEAK"
    if dmarc["status"] in ("quarantine", "reject") and spf["status"] in ("strict", "soft"):
        return "PROTECTED" if dmarc["status"] == "reject" else "PARTIAL"
    return "PARTIAL"


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit SPF, DKIM and DMARC for a domain.")
    parser.add_argument("-d", "--domain", required=True, help="domain to audit, e.g. example.com")
    parser.add_argument("--selectors", help="comma separated DKIM selectors to try (default: 14 common ones)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args()

    domain = args.domain.strip().lower().lstrip(".")
    selectors = [s.strip() for s in args.selectors.split(",")] if args.selectors else COMMON_SELECTORS

    spf = audit_spf(query(domain, "TXT"))
    dmarc = audit_dmarc(domain)
    dkim = audit_dkim(domain, selectors)
    verdict = overall(spf, dmarc, dkim)
    report = {"domain": domain, "spf": spf, "dmarc": dmarc, "dkim": dkim, "verdict": verdict}

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Domain : {domain}")
    print(f"Verdict: {verdict}")
    print("-" * 78)
    for label, key in (("SPF", "spf"), ("DMARC", "dmarc"), ("DKIM", "dkim")):
        item = report[key]
        print(f"[{label}] {item['status']}")
        if item["record"]:
            print(f"    {item['record'][:150]}")
        print(f"    {item['verdict']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
