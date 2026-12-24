# Integration Test — City Hospital (Secure Version)

Once each part of the app was working on its own, we wanted to be sure the whole thing actually fits together — that no feature was left disconnected and every page leads to the right next step for the right role. So we ran the secure app as a real server on a copy of our actual database (`hospital_secure.db`) and walked through the app end to end over HTTP, the same way a real user would, using `integration_test.py`.

Everything passed: **25 out of 25 integration checks**, on top of the **32 out of 32** in `test_security.py`. The app also started cleanly on our existing database (so the upgrade step works), and the vulnerable version still runs for the demo.

## What we walked through

We followed the complete journeys, not just isolated routes:

- **Public pages.** The home page loads and links to Search, Login, and Register. A guest who tries a private page is sent to the login screen.
- **A patient, start to finish.** Register a new account, log in, land on the dashboard, search for a doctor, open that doctor's schedule, book a free slot, see the booking appear on the dashboard, open its details, and cancel it.
- **A doctor, start to finish.** Log in, open the patient list, open a patient's appointment, and add a medical note — which then shows up on that patient's own appointment page. That last step is the real proof the two roles are wired together.
- **The boundaries hold.** A patient can open their own appointment but gets "not allowed" (403) on someone else's; the doctor-only page and the add-note action are both blocked for patients; a POST with no CSRF token is rejected; logging out only works as a POST.
- **No broken links.** Every link on the pages we visited resolves — nothing returns a 404 or a 500, so there are no orphan pages.

## Re-running it yourself

```
python app_secure.py          # one terminal
python integration_test.py    # another terminal
```

The test logs in, books, and cancels using the test accounts, so it writes a little demo data and then cleans up after itself. If you'd rather keep your main database untouched, point it at a copy first.

## Bottom line

All seven parts — configuration and database, sessions and CSRF, search and schedule, login and the audit log, booking and cancellation, authorization and medical notes, and the security headers — run together as one working site. Nothing is left standing on its own.
