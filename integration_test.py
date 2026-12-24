"""End-to-end integration test for the secure City Hospital app.
Drives a LIVE server over HTTP and walks every full user journey, checking that
each page links correctly to the next and that permissions hold across the whole site.

Run:
    python app_secure.py            # in one terminal (port 5001)
    python integration_test.py      # in another   (uses the test accounts)

Or pass a base URL:  python integration_test.py http://127.0.0.1:5001
It does NOT change any application code and uses the test accounts only.
"""
import sys, re, urllib.request, urllib.parse, http.cookiejar

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5001"
PW = {"doctor1": "Doctor@123", "patient1": "Pass@1234", "patient2": "Pass@5678"}

results = []
def check(name, ok, extra=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   [{extra}]" if extra and not ok else ""))

def browser():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))

def go(op, path, data=None):
    """GET or POST; returns (status, final_path, html). Follows redirects (urllib does)."""
    url = BASE + path
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        r = op.open(urllib.request.Request(url, data=body), timeout=15)
        return r.getcode(), r.geturl().replace(BASE, ""), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, path, e.read().decode()

def token(op, path="/login"):
    _, _, h = go(op, path)
    m = re.search(r'name="csrf_token" value="([^"]+)"', h)
    return m[1] if m else None

def login(op, name):
    data = {"username": name, "password": PW[name]}
    t = token(op, "/login")
    if t: data["csrf_token"] = t
    return go(op, "/login", data)

print(f"=== Integration test against {BASE} ===\n")

# --- 0. the site is up and the public pages link to login/register/search ---
guest = browser()
code, _, home = go(guest, "/")
check("Home page loads", code == 200)
check("Home links to Search, Login, Register",
      all(x in home for x in ('href="/search"', 'href="/login"', 'href="/register"')))

# --- 1. guest is blocked from private pages (sent to login) ---
_, dest, _ = go(guest, "/dashboard")
check("Guest visiting /dashboard is redirected to /login", dest == "/login")
code, _, _ = go(guest, "/book")
_, dest2, _ = go(guest, "/book")
check("Guest visiting /book is redirected to /login", dest2 == "/login")

# --- 2. registration -> login -> dashboard ---
import random
newuser = "itest%d" % random.randint(10000, 99999)
reg = browser()
t = token(reg, "/register")
code, dest, _ = go(reg, "/register", {"username": newuser, "password": "Test@1234", "csrf_token": t})
check("New patient can register (redirects to /login)", dest == "/login", f"code={code} dest={dest}")
code, dest, dash = go(reg, "/login", {"username": newuser, "password": "Test@1234", "csrf_token": token(reg, "/login")})
check("New patient can log in and reach the dashboard", "/dashboard" in dest or "appointments" in dash.lower())

# --- 3. PATIENT JOURNEY: search -> doctor schedule -> book -> dashboard -> appointment ---
p1 = browser(); login(p1, "patient1")

# search: empty shows all, by specialty filters, and rows link to /doctors/<id>
_, _, s_all = go(p1, "/search")
docs_links = re.findall(r'/doctors/(\d+)', s_all)
check("Search (no filter) lists doctors and links to their schedule", len(docs_links) >= 1, f"found {docs_links}")
_, _, s_card = go(p1, "/search?specialty=Cardiology")
check("Search filter by specialty works", "Cardiology" in s_card)

did = docs_links[0] if docs_links else "1"
_, _, sched = go(p1, f"/doctors/{did}")
check(f"Doctor schedule page loads and links to booking", f'/book?doctor_id={did}' in sched or "/book" in sched)

# book: open the booking form, read a free slot value, submit it
_, _, bookform = go(p1, f"/book?doctor_id={did}")
slots = re.findall(r'<option value="([^"]+\|\d{4}-\d{2}-\d{2})">', bookform)
booked_ok = False; appt_id = None
if slots:
    t = token(p1, "/book")
    code, dest, _ = go(p1, "/book", {"slot": slots[0], "notes": "integration test booking", "csrf_token": t})
    booked_ok = dest == "/dashboard"
check("Patient can book a free slot (redirects to dashboard)", booked_ok, f"slots={len(slots)}")

# dashboard shows the booking and links to its detail page
_, _, dash = go(p1, "/dashboard")
appt_ids = re.findall(r'/appointment/(\d+)', dash)
check("New booking appears on the dashboard with a detail link", len(appt_ids) >= 1, f"ids={appt_ids}")
if appt_ids:
    appt_id = appt_ids[0]
    code, _, detail = go(p1, f"/appointment/{appt_id}")
    check("Patient can open their own appointment detail", code == 200 and "Appointment #" in detail)

# --- 4. PERMISSION BOUNDARIES (the heart of the integration: pages wired to the right role) ---
# patient1 CAN open appointment 1 (their own), but NOT appointment 2 (patient2's)
code_own, _, _ = go(p1, "/appointment/1")
check("Patient can open their OWN appointment #1", code_own == 200, f"code={code_own}")
code, _, _ = go(p1, "/appointment/2")        # appointment 2 belongs to patient2
check("Patient is blocked (403) from another patient's appointment", code == 403, f"code={code}")
code, _, _ = go(p1, "/doctor")
check("Patient is blocked (403) from the doctor-only page", code == 403, f"code={code}")
t = token(p1, "/dashboard")
code, _, _ = go(p1, f"/appointment/1/note", {"note": "x", "csrf_token": t})
check("Patient cannot add a medical note (403)", code == 403, f"code={code}")

# CSRF: a POST without a token is rejected
code, _, _ = go(p1, "/book", {"slot": slots[0] if slots else "1|2030-01-01", "notes": "no token"})
check("POST without a CSRF token is rejected (400)", code == 400, f"code={code}")

# --- 5. DOCTOR JOURNEY: see patients -> open appointment -> add medical note ---
doc = browser(); login(doc, "doctor1")
code, _, docpage = go(doc, "/doctor")
check("Doctor can open the doctor page and see patients", code == 200 and "patient" in docpage.lower())
# doctor opens appointment #1 (belongs to doctor1) and adds a note
code, _, d_appt = go(doc, "/appointment/1")
check("Doctor can open their patient's appointment", code == 200)
t = token(doc, "/appointment/1")
note_text = "Integration note: review in one week"
code, dest, _ = go(doc, "/appointment/1/note", {"note": note_text, "csrf_token": t})
check("Doctor can add a medical note", "/appointment/1" in dest, f"dest={dest}")

# --- 6. the note is visible to the owning patient (patient1 owns appointment 1) ---
pat = browser(); login(pat, "patient1")
_, _, a1 = go(pat, "/appointment/1")
check("The medical note shows on the patient's appointment page", note_text in a1)

# --- 7. cancellation frees the flow; logout needs POST ---
if appt_id:
    t = token(p1, f"/appointment/{appt_id}")
    code, dest, _ = go(p1, f"/appointment/{appt_id}/cancel", {"csrf_token": t})
    check("Patient can cancel their own booking", dest == "/dashboard", f"dest={dest}")
code, _, _ = go(p1, "/logout")                      # GET must not log out
check("Logout by GET is refused (405)", code == 405, f"code={code}")
t = token(p1, "/dashboard")
code, dest, _ = go(p1, "/logout", {"csrf_token": t})
check("Logout by POST works", dest == "/")

# --- 8. no orphan pages: every linked route resolves (no 404/500) ---
linked = set(re.findall(r'href="(/[^"]*)"', home + s_all + dash))
broken = []
g2 = browser(); login(g2, "patient1")
for path in sorted(linked):
    c, _, _ = go(g2, path)
    if c in (404, 500): broken.append(f"{path}->{c}")
check("No linked page returns 404/500", not broken, ",".join(broken))

passed = sum(results)
print(f"\n{passed}/{len(results)} integration checks passed")
sys.exit(0 if passed == len(results) else 1)
