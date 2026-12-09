# Shadow Perimeter Domain Checker

[Español](README.es.md) · [Shadow Perimeter](https://shadowperimeter.com/)

A small Python command-line tool for people who manage a domain and want evidence they can discuss with their email provider. Check SPF, DMARC and MX, optionally inspect a TLS certificate, and share a report in English or Spanish.

**Try it offline** with Python 3.10 or newer. Run commands from this directory. On Windows, replace `python` with `py` if needed.

```sh
python checker.py --demo
python checker.py --demo --lang es --json sample.json
python -m unittest -v
```

The synthetic demo contains two conflicting SPF records, a monitoring-only DMARC policy and a null MX. It makes no network requests. No account or API key is required.

### Check your domain

Replace example.org with a domain you manage or have permission to check.

```sh
python checker.py example.org --json results.json
python checker.py example.org --tls --lang es
```

For optional PDF output, install ReportLab in your Python environment.

```sh
python -m pip install -r requirements-pdf.txt
python checker.py --demo --pdf sample.pdf
```

Choose fresh output filenames. Review reports before sharing them. JSON includes the queried domain, UTC time, mode, language and a list of checks with stable codes, evidence and localized guidance.

### Reading the results

| Status | Meaning |
|---|---|
| observed | A record or certificate was seen. Check whether it matches your intent. |
| review | Investigate a specific configuration or missing local record. |
| info | Context such as intentional monitoring or a domain that declines email. |
| unknown | The check could not finish. Retry before changing anything. |

Exit code 0 means all requested checks returned a result, including findings. Code 1 indicates an incomplete check. Code 2 indicates a usage or output error.

### Scope and privacy

Live DNS queries send the domain and its DMARC name to [Google Public DNS over HTTPS](https://developers.google.com/speed/public-dns/docs/doh/json). The optional TLS check opens a direct connection on port 443, verifies the certificate using Python's trust store and flags expiry within 30 days. Reports stay local. The tool never changes DNS.

This is a first review. It does not expand SPF includes, calculate lookup budgets, discover inherited DMARC policy, test DKIM, verify mail delivery or audit a full TLS configuration. A missing local record can coexist with an inherited policy. A DNS timeout cannot establish absence. Check legitimate senders and alignment before tightening policy.

### Contributing

See [contribution guidelines](CONTRIBUTING.md). Reproducible edge cases and translation fixes are welcome. Use fictional records and remove identifying data.

Maintained by Edgar Gutierrez. MIT license.
