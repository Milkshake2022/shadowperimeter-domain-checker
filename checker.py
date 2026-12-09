"""Shadow Perimeter domain checks. Python 3.10+."""
import argparse
import ipaddress
import json
import re
import shlex
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

from messages import M


def domain_name(value):
    try:
        name = value.strip().removesuffix(".").encode("idna").decode().lower()
        ipaddress.ip_address(name)
    except UnicodeError:
        raise argparse.ArgumentTypeError("Invalid domain")
    except ValueError:
        if (len(name) <= 253 and "." in name and not name.split(".")[-1].isdigit()
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                        for x in name.split("."))):
            return name
    raise argparse.ArgumentTypeError("Use a domain such as example.org")


def lookup(name, kind):
    query = urlencode({"name": name, "type": kind})
    try:
        with urlopen("https://dns.google/resolve?" + query, timeout=8) as response:
            data = json.load(response)
        status = data["Status"]
        if data.get("TC") or status not in (0, 3):
            return "unknown", [f"DNS status {status}, TC={bool(data.get('TC'))}"]
        if status == 3:
            return "absent", ["NXDOMAIN"]
        records = []
        for item in data.get("Answer", []):
            if item["type"] == {"TXT": 16, "MX": 15}[kind]:
                raw = item["data"]
                records.append("".join(shlex.split(raw)) if kind == "TXT" and raw.startswith('"') else raw)
        return ("ok", records) if records else ("absent", ["NODATA"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return "unknown", [type(exc).__name__]


def classify(check, answer):
    status, records = answer
    if status == "unknown":
        return "unknown", "retry", records
    if check == "MX":
        if status == "absent":
            return "info", "mx_missing", records
        if any(r.split() == ["0", "."] for r in records):
            return ("info", "null_mx", records) if len(records) == 1 else ("review", "mixed_mx", records)
        return "observed", "mx", records
    pattern = r"^v=spf1(?:\s|$)" if check == "SPF" else r"^v=dmarc1(?:\s*;|$)"
    found = [r for r in records if re.match(pattern, r, re.I)] if status == "ok" else []
    if not found:
        return "review", check.lower() + "_missing", records if status == "absent" else []
    if len(found) > 1:
        return "review", "multiple", found
    if check == "SPF":
        terms = found[0].lower().split()[1:]
        for i, term in enumerate(terms):
            if term in ("all", "+all"):
                return "review", "allow_all", found
            if term in ("-all", "~all", "?all"):
                if any("=" not in t for t in terms[i+1:]):
                    return "review", "unreachable", found
                if term == "?all":
                    return "review", "neutral", found
                break
        return "observed", "spf", found
    policies = [v.strip().lower() for k, sep, v in
                (part.partition("=") for part in found[0].split(";")) if k.strip().lower() == "p" and sep]
    if len(policies) != 1 or policies[0] not in ("none", "quarantine", "reject"):
        return "review", "policy", found
    if policies[0] == "none":
        return "info", "monitor", found
    return "observed", "enforce", found


def certificate(domain):
    try:
        with socket.create_connection((domain, 443), timeout=6) as conn:
            with ssl.create_default_context().wrap_socket(conn, server_hostname=domain) as tls:
                expiry = tls.getpeercert()["notAfter"]
        if ssl.cert_time_to_seconds(expiry) - time.time() <= 30 * 86400:
            return "review", "renew", [expiry]
        return "observed", "valid", [expiry]
    except ssl.SSLCertVerificationError as exc:
        return "review", "invalid", [exc.verify_message]
    except (OSError, ValueError, KeyError) as exc:
        return "unknown", "tls_retry", [type(exc).__name__]


DEMO = {"SPF": ("ok", ["v=spf1 -all", "v=spf1 ~all"]),
        "DMARC": ("ok", ["v=DMARC1; p=none"]), "MX": ("ok", ["0 ."])}


def audit(domain, demo=False, tls=False, lang="en"):
    rows = []
    for key in ("SPF", "DMARC", "MX"):
        name = "_dmarc." + domain if key == "DMARC" else domain
        answer = DEMO[key] if demo else lookup(name, "MX" if key == "MX" else "TXT")
        rows.append((key, classify(key, answer)))
    if tls and not demo:
        rows.append(("TLS", certificate(domain)))
    return {"domain": domain, "mode": "demo" if demo else "live",
            "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "language": lang,
            "checks": [dict(check=k, status=s, code=c, evidence=e, guidance=M[c][lang == "es"])
                       for k, (s, c, e) in rows]}


def pdf(report, path):
    from html import escape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    styles = getSampleStyleSheet()
    es = report["language"] == "es"
    story = [Paragraph("Shadow Perimeter", styles["Title"]),
             Paragraph(escape(report["domain"]), styles["Heading1"]),
             Paragraph(report["mode"].upper() + " / " + report["utc"], styles["Normal"])]
    for row in report["checks"]:
        story.extend([Spacer(1, 12), Paragraph(row["check"] + " / " + M[row["status"]][es], styles["Heading2"]),
                      Paragraph(escape(row["guidance"]), styles["Normal"])])
        for value in row["evidence"]:
            story.append(Paragraph(escape(ascii(value)[1:-1]), styles["Code"]))
    story.extend([Spacer(1, 18), Paragraph(M["limits"][es], styles["Normal"])])
    SimpleDocTemplate(str(path), title="Shadow Perimeter", author="Shadow Perimeter").build(story)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("domain", nargs="?", type=domain_name)
    g.add_argument("--demo", action="store_true", help="Synthetic offline example")
    p.add_argument("--tls", action="store_true", help="Connect to port 443 and check the certificate")
    p.add_argument("--lang", choices=["en", "es"], default="en")
    p.add_argument("--json", type=Path)
    p.add_argument("--pdf", type=Path)
    a = p.parse_args()
    if a.demo and a.tls:
        p.error("--demo is offline")
    if a.pdf and a.json and a.pdf.resolve() == a.json.resolve():
        p.error("Choose different output files")
    for path in (a.pdf, a.json):
        if path and path.exists():
            p.error(f"Output already exists: {path}")
    r = audit(a.domain or "example.org", a.demo, a.tls, a.lang)
    es = a.lang == "es"
    print("Shadow Perimeter |", r["mode"].upper(), r["domain"], r["utc"])
    for row in r["checks"]:
        print(row["check"], M[row["status"]][es], "-", row["guidance"])
    print(M["limits"][es])
    try:
        if a.pdf:
            pdf(r, a.pdf)
        if a.json:
            a.json.write_text(json.dumps(r, indent=2, ensure_ascii=False) + "\n", encoding="utf8")
    except ImportError:
        p.error("PDF requires ReportLab. Run python -m pip install -r requirements-pdf.txt")
    except OSError as exc:
        p.error(str(exc))
    return int(any(row["status"] == "unknown" for row in r["checks"]))


if __name__ == "__main__":
    raise SystemExit(main())
