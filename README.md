# MailShield Brief

A local command-line tool that checks a domain's email-authentication records and turns DMARC XML reports into summaries a non-technical reader can follow.

It is strictly passive: it reads public DNS records and report files you already have.

![Domain Hygiene Brief for the sample domain shop.example, listing one SPF and one DMARC finding with next steps](docs/images/domain-hygiene-brief.png)

## The problem

Three DNS-based standards help receiving mail servers tell real email from forged email:

- **SPF** lists the servers allowed to send for a domain.
- **DKIM** adds a signature that ties a message to a domain.
- **DMARC** connects both to the visible From address, says what to do when they fail, and requests reports.

Two things make them hard to use well. Mistakes are easy to miss, because a broken record usually fails silently. And DMARC reports arrive as compressed XML that shows IP addresses and pass/fail codes, not what to do next.

MailShield Brief handles both: `scan` and `brief` explain a domain's records, and `parse-reports` explains its DMARC reports.

## Setup

You need Python 3.11 or newer. In PowerShell, from the project folder:

```powershell
python -m venv .venv
```

```powershell
.venv\Scripts\python -m pip install -e ".[dev]"
```

```powershell
.venv\Scripts\Activate.ps1
```

On macOS or Linux, use `.venv/bin/python` and `source .venv/bin/activate` instead. Development and testing so far have been on Windows.

## Usage

### Try it offline

These use the sample data in this repository and make no DNS queries:

```powershell
mailshield brief --from-scan tests/fixtures/scan_weak.json
```

```powershell
mailshield parse-reports tests/fixtures/reports
```

### Scan domains

```powershell
mailshield scan example.com
```

```text
example.com: WARN
  [pass   ] SPF: SPF is set up
            The domain publishes a valid list of services allowed to send its email.
  [pass   ] DMARC: DMARC is enforced
            The policy is "reject": receivers are asked to reject email that fails the checks.
  [warn   ] DMARC: No DMARC reports requested
            The record has no address for aggregate reports, so nobody sees who is sending email as this domain.
            Fix: Add a "rua" address to receive the reports.
  note: rua tag (destination for aggregate reports) not found.
```

To scan a list and save the results:

```powershell
mailshield scan --file domains.csv --format json --output output/scan.json
```

A TXT list has one domain per line, and `#` starts a comment. A CSV uses its `domain` column, or the first column if there is no such header.

| Status | Meaning |
|---|---|
| `pass`, `warn`, `fail` | The check reached a conclusion |
| `unknown` | DNS did not answer reliably, so nothing is claimed |
| `not_found` | The domain does not exist |

### Create a Domain Hygiene Brief

This is a one-page summary of a scan, from a live check or saved results:

```powershell
mailshield brief example.com --format html --output output/brief.html
```

```powershell
mailshield brief example.com --from-scan output/scan.json
```

### Summarize DMARC reports

Pass files or folders containing `.xml`, `.xml.gz` or `.zip` reports:

```powershell
mailshield parse-reports reports/ --domain example.com --month 2026-11 --format html --output output/summary.html
```

![DMARC Report Summary for shop.example: 82.4% of 284 messages passed, with a table of sending IP addresses and two sources to review](docs/images/dmarc-report-summary.png)

`brief` writes Markdown or HTML, and `parse-reports` also writes JSON. The HTML has a print layout, so you can use Print > Save as PDF in a browser.

Exit codes are 0 for completed, 1 for nothing usable to report, and 2 for a usage error.

## Architecture

```mermaid
flowchart LR
    DNS[Public DNS] --> scanner[scanner.py]
    Files[DMARC reports<br>.xml .xml.gz .zip] --> parser[parser.py]
    scanner --> report[report.py]
    parser --> report
    report --> Out[Markdown or HTML]
```

| Module | Role |
|---|---|
| `scanner.py` | Looks up SPF, DMARC and MX records through [checkdmarc](https://github.com/domainaware/checkdmarc) and turns them into findings |
| `parser.py` | Reads DMARC reports with the standard library and totals them by source IP |
| `report.py` | Builds each document once, then renders it as Markdown or HTML |
| `cli.py` | Handles arguments, files and exit codes |

Some design choices:

- **A failed lookup is not a missing record.** checkdmarc raises the same "record not found" error for a DNS timeout and for a record that is really absent. The scanner checks the underlying DNS error and reports timeouts as `unknown`. No brief is created from an inconclusive scan.
- **Fixed DNS servers by default.** Some routers and internet providers return wrong answers. During development, one said `example.com` did not exist. MailShield therefore defaults to 1.1.1.1 and 8.8.8.8.
- **Alignment decides the result.** A message passes DMARC only if DKIM or SPF passes for the domain in the From address. A service that authenticates as its own domain is listed for review.
- **Neutral wording.** A failing source may be forwarding or an unfinished setup, so it is never described as proof of abuse.

## Safety and scope

**What it does**

- Asks DNS servers for public records. Nothing connects to the scanned domain's mail or web servers.
- Reads DMARC reports locally. They are not uploaded anywhere.

**What it will not do**

- Scan ports, connect to mail servers, or guess names by brute force
- Send or spoof email
- Include exploit code

**Untrusted report files.** DMARC reports come from third parties, so the parser:

- refuses XML with a DTD, which blocks entity-expansion attacks
- limits each file to 50 MB after decompression, and each zip to 100 reports
- never extracts archives to disk
- escapes all report and DNS text in Markdown and HTML output

**Privacy.** The DNS servers you use can see which domains you look up. By default those are run by Cloudflare and Google.

## Configuration

No passwords or API keys are needed. These optional environment variables are listed in `.env.example`, which is not loaded automatically:

| Variable | Default | Purpose |
|---|---|---|
| `MAILSHIELD_NAMESERVERS` | `1.1.1.1,8.8.8.8` | DNS servers, or `system` for your computer's own |
| `MAILSHIELD_DNS_TIMEOUT` | `4` | Seconds per lookup |

## Tests

```powershell
python -m pytest -q
```

The tests block network access. DNS answers are faked beneath checkdmarc, so its real record parsing still runs.

## Limitations

- Scans do not check DKIM, because its record names cannot be listed from DNS. DMARC reports do include DKIM results.
- Source IP addresses are not matched to company names.
- Reports must be downloaded by hand.
- `--month` goes by each report's start date in UTC.
- The sample reports are synthetic. Unusual real-world reports may reveal gaps.

## License

[MIT](LICENSE)
