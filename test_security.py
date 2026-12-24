"""Compares app_vulnerable.py with app_secure.py.   Run:  python test_security.py
Uses temporary databases, so your real .db files are not touched. No server needs to be running."""
import importlib.util, os, re, sqlite3, sys, tempfile, threading
from datetime import date, timedelta
HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()

def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    m.DB = os.path.join(TMP, name + ".db"); m.init(); return m

vuln, sec = load("app_vulnerable"), load("app_secure")
PW = {"doctor1": "Doctor@123", "patient1": "Pass@1234", "patient2": "Pass@5678"}
VPW = {"doctor1": "doctor123", "patient1": "pass123", "patient2": "pass456"}

class User:
    """A browser: keeps cookies and sends the page's CSRF token when the app has one"""
    def __init__(self, m, name=None, ip="10.0.0.1"):
        self.m, self.c, self.env = m, m.app.test_client(), {"REMOTE_ADDR": ip}
        if name:
            r = self.post("/login", username=name, password=(PW if m is sec else VPW)[name])
            assert r.status_code == 302, "login failed for " + name
    def get(self, url): return self.c.get(url, environ_base=self.env)
    def post(self, url, token=True, **data):
        if token and self.m is sec:
            data["csrf_token"] = re.search(r'name="csrf_token" value="([^"]+)"', self.get("/dashboard" if self.logged() else "/login").text)[1]
        return self.c.post(url, data=data, environ_base=self.env)
    def logged(self): return 'href="/dashboard"' in self.get("/").text

def sql(m, q, *a):
    c = sqlite3.connect(m.DB); r = c.execute(q, a).fetchall(); c.commit(); c.close(); return r
def clear_fails(): sql(sec, "DELETE FROM audit_log")

results = []
def compare(name, attack):
    """attack(module) -> True when the attack works"""
    v, s = attack(vuln), attack(sec); clear_fails()
    results.append(v and not s); print(f"{'OK  ' if v and not s else 'FAIL'} {name:<44} vulnerable: {'HACKED' if v else 'safe':<8} secure: {'HACKED' if s else 'safe'}")
def check(name, ok):
    clear_fails(); results.append(bool(ok)); print(f"{'OK  ' if ok else 'FAIL'} {name}")

print("--- Attacks: before / after ---")
def sqli_login(m): return User(m).post("/login", username="doctor1' -- ", password="x").status_code == 302
compare("SQL injection in login", sqli_login)
def sqli_search(m):
    key = "q" if m is vuln else "name"
    r = User(m).get(f"/search?{key}=zzz' OR 1=1 -- "); return "Dr. Sara" in r.text
compare("SQL injection in search", sqli_search)
def idor(m): return "diabetes" in User(m, "patient1").get("/appointment/2").text
compare("IDOR: patient1 opens patient2's appointment", idor)
def role(m): return "diabetes" in User(m, "patient1").get("/doctor").text
compare("Patient opens the doctor page", role)
def xss(m):
    sql(m, "UPDATE appointments SET notes='<script>alert(1)</script>' WHERE id=1")
    r = "<script>alert(1)" in User(m, "doctor1").get("/doctor").text + User(m, "patient1").get("/appointment/1").text
    sql(m, "UPDATE appointments SET notes='Chest pain checkup' WHERE id=1"); return r
compare("Stored XSS in appointment notes", xss)
def brute(m):
    u = User(m)
    for _ in range(6): u.post("/login", username="patient1", password="wrong")
    return u.post("/login", username="patient1", password=(PW if m is sec else VPW)["patient1"]).status_code == 302
compare("Unlimited password guessing", brute)
def plain(m): return not sql(m, "SELECT password FROM users WHERE id=1")[0][0].startswith("scrypt:")
compare("Plain-text passwords in the database", plain)
def csrf(m):
    n = lambda: sql(m, "SELECT COUNT(*) FROM appointments")[0][0]
    with sec.app.test_request_context(): s = next(s for s in sec.upcoming_slots(1) if s["free"])
    before = n(); User(m, "patient1").post("/book", token=False, doctor_id="1", date=s["date"], notes="x", slot=f"{s['id']}|{s['date']}")
    return n() > before
compare("CSRF: booking sent from another site", csrf)
def leak(m): return "SQL error" in User(m).get("/search?q='x&name='x").text
compare("SQL errors shown to the user", leak)
def key(m): return isinstance(m.app.secret_key, str) and len(m.app.secret_key) < 16
compare("Guessable secret key (forged session)", key)

print("--- ZAP findings ---")
h = User(sec).get("/login").headers; csp = h["Content-Security-Policy"]
check("CSP defines base-uri, form-action, frame-ancestors", all(x in csp for x in ("base-uri", "form-action", "frame-ancestors")))
check("CSP has no unsafe-inline", "unsafe" not in csp)
pages = [User(sec).get(p).text for p in ("/", "/search", "/doctors/1", "/login", "/register", "/nope")]
pages += [User(sec, "doctor1").get(p).text for p in ("/dashboard", "/doctor", "/book", "/book?doctor_id=1", "/appointment/1")]
check("No inline style or script left in any page", not any(re.search(r"style=|<style|<script|\son\w+=", p) for p in pages))
check("Server header hides versions", not re.search(r"\d|werkzeug|python", sec.QuietHandler.version_string(None), re.I))
check("Error pages carry the headers too", "Content-Security-Policy" in User(sec).get("/nope").headers)
check("Patient pages are not cached", User(sec, "patient1").get("/dashboard").headers["Cache-Control"] == "no-store")

print("--- Completed features ---")
def slots(did):
    with sec.app.test_request_context(): return sec.upcoming_slots(did)
p1, p2 = User(sec, "patient1"), User(sec, "patient2")
slot = next(s for s in slots(2) if s["free"]); val = f"{slot['id']}|{slot['date']}"
check("Booking works", p1.post("/book", slot=val, notes="hello").status_code == 302 and slot["date"] in p1.get("/dashboard").text)
check("Same slot cannot be booked twice", p2.post("/book", slot=val, notes="").status_code == 409)
aid = sql(sec, "SELECT MAX(id) FROM appointments")[0][0]
check("Only the owner can cancel", p2.post(f"/appointment/{aid}/cancel").status_code == 403)
check("Owner cancels, slot is free again", p1.post(f"/appointment/{aid}/cancel").status_code == 302 and p2.post("/book", slot=val, notes="").status_code == 302)
off = next(s for s in slots(2) if not s["free"] and s["time"] == "11:00")
wrong_day = (date.fromisoformat(slot["date"]) + timedelta(days=1)).isoformat()
bad = [f"{off['id']}|{off['date']}", f"{slot['id']}|2020-01-05", f"{slot['id']}|9999-99-99", f"{slot['id']}|{wrong_day}", "999|2030-01-01", "x"]
check("Past, wrong-day, unavailable or fake slots refused", all(p1.post("/book", slot=b, notes="").status_code in (400, 409) for b in bad))
other = next(s for s in slots(3) if s["free"]); codes = []
users = [User(sec, n) for n in ("patient1", "patient2")]
ts = [threading.Thread(target=lambda u=u: codes.append(u.post("/book", slot=f"{other['id']}|{other['date']}", notes="").status_code)) for u in users]
[t.start() for t in ts]; [t.join() for t in ts]
check("Two people booking at the same moment: one wins", sorted(codes) == [302, 409])
check("Logout needs POST", p1.get("/logout").status_code == 405 and p1.post("/logout").status_code == 302 and not p1.logged())
n = User(sec); r1 = n.post("/register", username="newpatient", password="abc12345"); r2 = n.post("/register", username="weakone", password="12345678")
check("Register works and refuses weak passwords", r1.status_code == 302 and r2.status_code == 400)
def spray():
    u = User(sec, ip="10.9.9.9")
    for i in range(20): u.post("/login", username=f"user{i}", password="Aa123456")
    return u.post("/login", username="patient1", password=PW["patient1"]).status_code == 429 and User(sec, "patient1", ip="10.0.0.2").logged()
check("One IP trying many users is blocked, others are not", spray())
User(sec).post("/login", username="patient1", password="secret-guess")
log = str(sql(sec, "SELECT * FROM audit_log")); check("Audit log records failures without the password", "LOGIN_FAILED" in log and "secret-guess" not in log)
def old_db():
    p = os.path.join(TMP, "old.db"); c = sqlite3.connect(p)
    c.executescript("CREATE TABLE appointments(id INTEGER PRIMARY KEY, patient_id INTEGER, doctor_id INTEGER, date TEXT, notes TEXT);"
        "INSERT INTO appointments VALUES(7,2,1,'2026-01-10','old note');"); c.close()
    keep, sec.DB = sec.DB, p; sec.init(); sec.init(); r = sql(sec, "SELECT id,notes,status FROM appointments"); sec.DB = keep
    return r == [(7, "old note", "booked")]
check("An older database is upgraded without losing data", old_db())

print("--- Doctor medical notes (role capability) ---")
# appointment 1 belongs to patient2 and doctor1
doc = User(sec, "doctor1")
check("Doctor adds a medical note to their own appointment", doc.post("/appointment/1/note", note="BP a little high, review in a week").status_code == 302)
check("The note shows on the patient's own appointment page", "BP a little high" in User(sec, "patient1").get("/appointment/1").text)
check("A patient cannot add a medical note", User(sec, "patient1").post("/appointment/1/note", note="x").status_code == 403)
check("A patient cannot read notes on someone else's appointment", User(sec, "patient2").get("/appointment/1").status_code == 403)
check("An empty medical note is refused", doc.post("/appointment/1/note", note="   ").status_code == 400)

print(f"\n{sum(results)}/{len(results)} passed"); sys.exit(not all(results))
