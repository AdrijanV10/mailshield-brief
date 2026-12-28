# MailShield Brief

Open-source portfolio project: a local CLI that checks SPF/DMARC passively and turns DMARC aggregate reports into plain-English summaries.

## Scope boundaries (do not cross)
- Passive DNS/HTTP/XML inspection only. The MVP uses DNS only for scans.
- Never add port scanning, SMTP connections, brute forcing (including DKIM selector guessing), exploit payloads, or email sending/spoofing.
- Do not call `checkdmarc.check_domains()` or `checkdmarc.smtp`; use the SPF, DMARC and MX-record lookups already in `scanner.py`.
- No secrets in code. Settings come from environment variables listed in `.env.example`.
- Never commit real DMARC reports or generated output. Fixtures use reserved names and IPs (`.example`, `.test`, `192.0.2.0/24`).

## Commands (PowerShell)
- Setup: `python -m venv .venv`, then `.venv\Scripts\python -m pip install -e ".[dev]"`
- Test: `.venv\Scripts\python -m pytest -q`
- Offline dry run: `.venv\Scripts\mailshield parse-reports tests/fixtures/reports` and `.venv\Scripts\mailshield brief --from-scan tests/fixtures/scan_weak.json`

## Layout
- `scanner.py`: DNS lookups to findings. `parser.py`: report files to totals. `report.py`: both to Markdown/HTML. `cli.py`: arguments, files, exit codes.

## Wording
- Neutral and educational, for a non-technical reader. No sales, outreach, or client framing, and no sender branding.
- The two outputs are the "Domain Hygiene Brief" and the "DMARC Report Summary".

## Rules that protect accuracy
- A DNS timeout or server failure is `unknown`, never "missing". checkdmarc raises `SPFRecordNotFound` for both, so keep `_is_lookup_failure()`.
- No brief for `unknown` or `not_found` results.
- DMARC passes if aligned DKIM **or** aligned SPF passes. Raw passes for another domain do not count.
- A failing source is not proof of abuse; keep the wording neutral.
- Never mix domains in one summary.
- Report files are untrusted: keep the DTD refusal, size caps, and escaping in both renderers.

## Tests
- No network: `conftest.py` blocks sockets. Use the `fake_dns` fixture, which sits beneath checkdmarc so its real parsing runs.
- README screenshots in `docs/images/` come from the offline dry run. Regenerate them if the layout or wording changes.
- When upgrading checkdmarc, run the tests plus one live `mailshield scan example.com`.
