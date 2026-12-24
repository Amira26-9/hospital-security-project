# City Hospital — Security Project

A hospital appointment portal built twice: one version with deliberate vulnerabilities for testing, and one secured version with the problems fixed. Built with Flask and SQLite. Everything here is for local testing on your own machine only.

## Running it

```
pip install -r requirements.txt

python app_vulnerable.py      # vulnerable version  -> http://127.0.0.1:5000
python app_secure.py          # secure version      -> http://127.0.0.1:5001

python test_security.py       # runs every attack against both versions (prints the score at the end)
python integration_test.py    # walks the whole secure site end to end (needs app_secure.py running)
python app_secure.py log      # prints the last 50 entries from the audit log
```

## Notes

- **HTTPS (optional):** on Windows CMD run `set HTTPS=1` then `python app_secure.py`, and open `https://127.0.0.1:5001`. The browser warning is expected because the certificate is self-signed/local.
- Keep the `static` folder next to `app_secure.py` (it holds the stylesheet).
- If you already have an old `hospital_secure.db`, put it next to the app — it upgrades itself without losing data.
- The vulnerable version is for testing on your own machine only.

## Test accounts

| Account | Secure version | Vulnerable version |
|---|---|---|
| doctor1 | Doctor@123 | doctor123 |
| patient1 | Pass@1234 | pass123 |
| patient2 | Pass@5678 | pass456 |

## What's in the repo

- `app_secure.py`, `app_vulnerable.py` — the two builds
- `test_security.py`, `integration_test.py` — automated and end-to-end tests
- `DOCUMENTATION.md` — the full security write-up (assets, threats, attacks, fixes)
- `INTEGRATION_REPORT.md` — the integration test results
- `recording_script.md` — the plan for the demo recording
- `evidence/` — sqlmap output, intercept logs, and the before/after ZAP reports
