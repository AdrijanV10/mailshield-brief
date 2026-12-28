# MailShield Brief

Checks a domain's public email-authentication settings and explains DMARC reports in plain English. It runs locally and is strictly passive: it reads public DNS records and report files you already have. It never connects to mail servers or sends email.

## Setup

Python 3.11 or newer, in PowerShell:

```powershell
python -m venv .venv
```

```powershell
.venv\Scripts\python -m pip install -e ".[dev]"
```

```powershell
.venv\Scripts\Activate.ps1
```

## Use

Check one domain, or a list:

```powershell
mailshield scan example.com
```

```powershell
mailshield scan --file prospects.csv --format json --output output/scan.json
```

A TXT list has one domain per line (`#` starts a comment). A CSV uses its `domain` column, or the first column if there is no such header.

Create a one-page Prospect Brief, from a live check or a saved scan:

```powershell
mailshield brief example.com --format html --output output/brief.html
```

```powershell
mailshield brief example.com --from-scan output/scan.json
```

Create a Monthly Client Summary from `.xml`, `.xml.gz` or `.zip` reports:

```powershell
mailshield parse-reports reports/ --domain example.com --month 2026-11 --format html --output output/summary.html
```

For a PDF, open the HTML file in a browser and choose Print, then Save as PDF.

## Results

| Status | Meaning |
|---|---|
| pass / warn / fail | A conclusion was reached |
| unknown | DNS did not answer reliably. Nothing is claimed and no brief is made |
| not_found | The domain does not exist. Check the spelling |

Exit codes: 0 completed, 1 nothing usable to report, 2 usage error.

## Settings

Set these as environment variables. `.env.example` lists them; the file is not loaded automatically.

- `MAILSHIELD_NAMESERVERS`: DNS servers, default `1.1.1.1,8.8.8.8`. Their operators (Cloudflare and Google) can see which domains you look up. Use `system` for your computer's own DNS.
- `MAILSHIELD_DNS_TIMEOUT`: seconds per lookup, default 4.
- `MAILSHIELD_SENDER_NAME`, `MAILSHIELD_SENDER_CONTACT`: shown on briefs and summaries.

## Limitations

- DKIM is not checked in scans, because its record names cannot be listed from DNS. DMARC reports do include DKIM results.
- Source IPs are not matched to company names.
- `--month` uses each report's start date in UTC.
- Reports must be downloaded by hand; there is no mailbox access.
