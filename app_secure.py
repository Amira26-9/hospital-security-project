# ✅ النسخة المؤمّنة الكاملة - كل جزء متعلّم عليه برقم العضو المسؤول عنه
import hmac, os, re, secrets, sqlite3, sys, time
from datetime import date, timedelta
from functools import wraps
from flask import Flask, abort, g, redirect, render_template_string, request, session
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

# ======================= MEMBER 1: الإعدادات + قاعدة البيانات =======================
HTTPS = bool(os.environ.get("HTTPS"))
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)      # مفتاح قوي، مش مكتوب في الكود
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,                       # الجافاسكريبت ما تقدرش تقرا الكوكي
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=HTTPS,                        # مع HTTPS الكوكي ما تتبعتش على HTTP
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),   # خروج تلقائي بعد 30 دقيقة من غير نشاط
    MAX_CONTENT_LENGTH=64 * 1024,                       # أقصى حجم للطلب 64KB
)
DB = os.environ.get("HOSPITAL_DB", "hospital_secure.db")

def connect():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def db():
    """اتصال واحد لكل request، وبيتقفل لوحده في الآخر"""
    if "db" not in g: g.db = connect()
    return g.db

@app.teardown_appcontext
def close_db(_):
    c = g.pop("db", None)
    if c is not None: c.close()

def init():
    new = not os.path.exists(DB)
    c = connect()
    if new: create_tables(c)
    upgrade(c)
    c.commit(); c.close()

def create_tables(c):
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, doctor_id INTEGER);
    CREATE TABLE doctors(id INTEGER PRIMARY KEY, name TEXT, specialty TEXT, location TEXT, bio TEXT);
    CREATE TABLE schedule(id INTEGER PRIMARY KEY, doctor_id INTEGER REFERENCES doctors(id), day TEXT, time TEXT, is_available INTEGER DEFAULT 1);
    CREATE TABLE appointments(id INTEGER PRIMARY KEY, patient_id INTEGER, doctor_id INTEGER, date TEXT, notes TEXT);
    INSERT INTO doctors VALUES
      (1,'Dr. Ahmed','Cardiology','Cairo','Consultant cardiologist, 15 years of experience.'),
      (2,'Dr. Sara','Dermatology','Giza','Skin and laser treatments.'),
      (3,'Dr. Omar','Neurology','Alexandria','Headaches and nerve disorders.'),
      (4,'Dr. Mariam','Cardiology','Alexandria','Preventive cardiology.');
    INSERT INTO appointments VALUES (1,2,1,'2026-01-10','Chest pain checkup'),(2,3,1,'2026-01-11','Private: diabetes follow-up');
    """)
    for doc in (1, 2, 3, 4):
        for day in ("Sunday", "Monday", "Tuesday", "Wednesday"):
            for t, av in (("10:00", 1), ("11:00", 0), ("13:00", 1)):
                c.execute("INSERT INTO schedule(doctor_id,day,time,is_available) VALUES(?,?,?,?)", (doc, day, t, av))
    # حسابات للتجربة فقط
    for u, p, r, d in [("doctor1", "Doctor@123", "doctor", 1), ("patient1", "Pass@1234", "patient", None), ("patient2", "Pass@5678", "patient", None)]:
        c.execute("INSERT INTO users(username,password,role,doctor_id) VALUES(?,?,?,?)", (u, generate_password_hash(p), r, d))

def upgrade(c):
    """بيزوّد الأعمدة والجداول الجديدة على قاعدة بيانات قديمة من غير ما يمسح بياناتها"""
    cols = [r["name"] for r in c.execute("PRAGMA table_info(appointments)")]
    if "time" not in cols: c.execute("ALTER TABLE appointments ADD COLUMN time TEXT")
    if "status" not in cols: c.execute("ALTER TABLE appointments ADD COLUMN status TEXT NOT NULL DEFAULT 'booked'")
    # قاعدة البيانات نفسها بتمنع حجز نفس الميعاد مرتين
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_booking_per_slot ON appointments(doctor_id,date,time) WHERE status='booked'")
    c.execute("CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, at REAL, event TEXT, username TEXT, ip TEXT, detail TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS audit_user ON audit_log(username,event)")
    c.execute("CREATE INDEX IF NOT EXISTS audit_ip ON audit_log(ip,event)")
    # الطبيب بيكتب ملاحظات طبية مربوطة بالحجز (صلاحية للطبيب بس، المريض يقراها بس)
    c.execute("CREATE TABLE IF NOT EXISTS medical_notes(id INTEGER PRIMARY KEY, appointment_id INTEGER, author_id INTEGER, note TEXT, at REAL)")
    c.execute("CREATE INDEX IF NOT EXISTS note_appt ON medical_notes(appointment_id)")

# ================== MEMBER 2: القالب + الجلسات + الحماية من CSRF ====================
LAYOUT = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>City Hospital</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}"></head><body>
<h2>🏥 City Hospital</h2><nav><a href="/">Home</a> <a href="/search">Search</a>
{% if session.uid %}<a href="/dashboard">Dashboard</a> <a href="/book">Book</a>
{% if session.role == 'doctor' %}<a href="/doctor">Doctor</a>{% endif %}
<form method="post" action="/logout">{{ csrf() }}<button>Logout</button></form>
{% else %}<a href="/login">Login</a> <a href="/register">Register</a>{% endif %}</nav><hr>
{% if msg %}<p class="msg">{{ msg }}</p>{% endif %}"""

def page(body, msg=None, **k):
    """body ثابت من عندنا دايماً. كلام المستخدم بيدخل كمتغير، فـ Jinja بتعمله escape"""
    return render_template_string(LAYOUT + body, msg=msg, **k)

def csrf_token():
    if "csrf" not in session: session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

@app.context_processor
def csrf_helper():
    def csrf():
        return Markup('<input type="hidden" name="csrf_token" value="{}">').format(csrf_token())
    return {"csrf": csrf}

@app.before_request
def check_csrf():
    """أي POST لازم يرجّع نفس التوكن اللي في الجلسة"""
    if request.method == "POST":
        sent, real = request.form.get("csrf_token", ""), session.get("csrf", "")
        if not real or not hmac.compare_digest(sent.encode(), real.encode()):
            audit("CSRF_BLOCKED", detail=request.path)
            abort(400)

def login_required(role=None):
    """الصفحة لازم login، ولو role متحدد لازم المستخدم يكون بنفس الدور"""
    def deco(f):
        @wraps(f)
        def inner(*a, **k):
            if "uid" not in session: return redirect("/login")
            if role and session["role"] != role:
                audit("FORBIDDEN", detail=request.path); abort(403)
            return f(*a, **k)
        return inner
    return deco

@app.route("/")
def home(): return page("<p>Welcome to the appointment portal.</p>")

@app.route("/logout", methods=["POST"])      # POST عشان موقع تاني ما يقدرش يخرّج المستخدم بلينك
def logout():
    audit("LOGOUT"); session.clear(); return redirect("/")

# ======================= MEMBER 3: بحث عن دكتور + جدول المواعيد =======================
def like(v):
    """يخلّي % و _ حروف عادية بدل ما تبقى wildcards"""
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

SEARCH_PAGE = """
<h3>Find a doctor</h3>
<form method="get" action="/search">
  <label>Name <input name="name" value="{{ name }}" maxlength="60"></label>
  <label>Specialty <select name="specialty">
    <option value="">All specialties</option>
    {% for s in specs %}<option value="{{ s }}" {% if s == specialty %}selected{% endif %}>{{ s }}</option>{% endfor %}
  </select></label>
  <label>Location <input name="location" value="{{ location }}" maxlength="60"></label>
  <button>Search</button>
</form>
{% if searched %}<p>Results for: {{ name }} {{ specialty }} {{ location }}</p>{% endif %}
{% if rows %}
<table>
  <tr><th>Name</th><th>Specialty</th><th>Location</th><th>Schedule</th></tr>
  {% for r in rows %}
  <tr><td>{{ r.name }}</td><td>{{ r.specialty }}</td><td>{{ r.location }}</td>
      <td><a href="/doctors/{{ r.id }}">View schedule</a></td></tr>
  {% endfor %}
</table>
{% else %}<p>No doctors found.</p>{% endif %}
"""

@app.route("/search")
def search():
    name = request.args.get("name", "").strip()[:60]
    specialty = request.args.get("specialty", "").strip()[:60]
    location = request.args.get("location", "").strip()[:60]
    sql = "SELECT id,name,specialty,location FROM doctors WHERE name LIKE ? ESCAPE '\\' AND location LIKE ? ESCAPE '\\'"
    params = [like(name), like(location)]                 # prepared statement: المدخلات parameters بس
    if specialty:
        sql += " AND specialty = ?"; params.append(specialty)
    c = db()
    rows = c.execute(sql + " ORDER BY name", params).fetchall()    # فلاتر فاضية = كل الدكاترة
    specs = [r[0] for r in c.execute("SELECT DISTINCT specialty FROM doctors ORDER BY specialty")]
    return page(SEARCH_PAGE, rows=rows, specs=specs, name=name, specialty=specialty,
                location=location, searched=bool(name or specialty or location))

SCHEDULE_PAGE = """
<h3>{{ d.name }}</h3>
<p>Specialty: {{ d.specialty }}<br>Location: {{ d.location }}<br>{{ d.bio }}</p>
<h4>Schedule for the next 7 days</h4>
{% if slots %}
<table>
  <tr><th>Day</th><th>Date</th><th>Time</th><th>Status</th></tr>
  {% for s in slots %}<tr><td>{{ s.day }}</td><td>{{ s.date }}</td><td>{{ s.time }}</td><td>{{ 'Available' if s.free else 'Booked' }}</td></tr>{% endfor %}
</table>
<p><a href="/book?doctor_id={{ d.id }}">Book with {{ d.name }}</a></p>
{% else %}<p>No schedule yet.</p>{% endif %}
<p><a href="/search">&larr; Back to search</a></p>
"""

@app.route("/doctors/<int:did>")
def doctor_schedule(did):
    d = db().execute("SELECT * FROM doctors WHERE id=?", (did,)).fetchone()
    if not d: abort(404)
    return page(SCHEDULE_PAGE, d=d, slots=upcoming_slots(did, 7))

# =================== MEMBER 4: التسجيل + الدخول + القفل + سجل الأحداث ================
MAX_FAILS, LOCK_SECONDS = 5, 60          # لكل username
MAX_IP_FAILS, IP_WINDOW = 20, 300        # لكل IP: ضد تجربة باسورد واحد على يوزرات كتير
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

def audit(event, username=None, detail=""):
    """يسجّل مين عمل إيه وإمتى ومنين. عمرنا ما بنسجّل باسورد"""
    c = db()
    c.execute("INSERT INTO audit_log(at,event,username,ip,detail) VALUES(?,?,?,?,?)",
              (time.time(), event, username or session.get("username"), request.remote_addr, detail[:200]))
    c.commit()

def locked(username):
    c, now = db(), time.time()
    last_ok = c.execute("SELECT MAX(at) FROM audit_log WHERE username=? AND event='LOGIN_OK'", (username,)).fetchone()[0] or 0
    n, last = c.execute("SELECT COUNT(*), MAX(at) FROM audit_log WHERE username=? AND event='LOGIN_FAILED' AND at>?",
                        (username, max(last_ok, now - 900))).fetchone()
    ip_n = c.execute("SELECT COUNT(*) FROM audit_log WHERE ip=? AND event='LOGIN_FAILED' AND at>?",
                     (request.remote_addr, now - IP_WINDOW)).fetchone()[0]
    return (n >= MAX_FAILS and now - last < LOCK_SECONDS) or ip_n >= MAX_IP_FAILS

def strong(p): return 8 <= len(p) <= 128 and re.search(r"[A-Za-z]", p) and re.search(r"\d", p)

REGISTER_PAGE = """<h3>Register</h3><form method="post">{{ csrf() }}
<label>User <input name="username" maxlength="30" autocomplete="username" required></label>
<label>Pass <input name="password" type="password" maxlength="128" autocomplete="new-password" required></label>
<button>Register</button></form>"""
LOGIN_PAGE = """<h3>Login</h3><form method="post">{{ csrf() }}
<label>User <input name="username" maxlength="30" autocomplete="username" required></label>
<label>Pass <input name="password" type="password" maxlength="128" autocomplete="current-password" required></label>
<button>Login</button></form>"""

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET": return page(REGISTER_PAGE)
    u, p = request.form["username"].strip(), request.form["password"]
    if not re.fullmatch(r"\w{3,30}", u) or not strong(p):
        return page(REGISTER_PAGE, "Invalid username, or password must be 8+ chars with letters and digits."), 400
    try:
        c = db()
        c.execute("INSERT INTO users(username,password,role) VALUES(?,?,'patient')", (u, generate_password_hash(p))); c.commit()
    except sqlite3.IntegrityError:
        return page(REGISTER_PAGE, "Username taken."), 409
    audit("REGISTER", u)
    return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET": return page(LOGIN_PAGE)
    u, p = request.form["username"].strip()[:30], request.form["password"][:128]
    if locked(u):
        audit("LOGIN_LOCKED", u)
        return page(LOGIN_PAGE, "Too many failed attempts. Try again later."), 429
    r = db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()     # prepared statement
    # حتى لو اليوزر مش موجود بنحسب hash، عشان وقت الرد ما يكشفش مين متسجل
    ok = check_password_hash(r["password"] if r else DUMMY_HASH, p)
    if not (r and ok):
        audit("LOGIN_FAILED", u)
        return page(LOGIN_PAGE, "Wrong credentials"), 401
    session.clear(); session.permanent = True      # جلسة جديدة بعد الدخول
    session.update(uid=r["id"], username=r["username"], role=r["role"], doctor_id=r["doctor_id"])
    audit("LOGIN_OK", u)
    return redirect("/dashboard")

# ==================== MEMBER 5: حجز المواعيد + إلغاء الحجز ===========================
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
BOOKING_DAYS = 14                        # الحجز متاح من بكرة لحد 14 يوم

def upcoming_slots(did, days=BOOKING_DAYS):
    """الجدول الأسبوعي + الحجوزات الفعلية = المواعيد بتاريخها وحالتها"""
    c = db()
    weekly = c.execute("SELECT * FROM schedule WHERE doctor_id=? ORDER BY time", (did,)).fetchall()
    taken = {(r["date"], r["time"]) for r in c.execute(
        "SELECT date,time FROM appointments WHERE doctor_id=? AND status='booked'", (did,))}
    out = []
    for i in range(1, days + 1):
        d = date.today() + timedelta(days=i)
        for s in weekly:
            if s["day"] == DAYS[d.weekday()]:
                free = bool(s["is_available"]) and (d.isoformat(), s["time"]) not in taken
                out.append({"id": s["id"], "day": s["day"], "date": d.isoformat(), "time": s["time"], "free": free})
    return out

BOOK_PAGE = """<h3>Book an appointment</h3>
{% if not d %}
<form method="get"><label>Doctor <select name="doctor_id">
{% for x in docs %}<option value="{{ x.id }}">{{ x.name }} - {{ x.specialty }}</option>{% endfor %}
</select></label><button>Show times</button></form>
{% else %}
<p>{{ d.name }} - {{ d.specialty }} (<a href="/book">change doctor</a>)</p>
{% if slots %}<form method="post">{{ csrf() }}
<label>Time <select name="slot">{% for s in slots %}<option value="{{ s.id }}|{{ s.date }}">{{ s.day }} {{ s.date }} {{ s.time }}</option>{% endfor %}</select></label>
<label>Notes <textarea name="notes" maxlength="500"></textarea></label>
<button>Book</button></form>{% else %}<p>No free times in the next two weeks.</p>{% endif %}
{% endif %}"""

@app.route("/book", methods=["GET", "POST"])
@login_required()
def book():
    c = db()
    if request.method == "POST":
        m = re.fullmatch(r"(\d{1,9})\|(\d{4}-\d{2}-\d{2})", request.form["slot"], re.ASCII)
        if not m: abort(400)
        slot = c.execute("SELECT * FROM schedule WHERE id=?", (int(m[1]),)).fetchone()
        if not slot: abort(400)
        # الدكتور والساعة من قاعدة البيانات مش من الفورم، والميعاد لازم يكون من المتاح فعلاً
        did = slot["doctor_id"]
        free = any(s["free"] and s["id"] == slot["id"] and s["date"] == m[2] for s in upcoming_slots(did))
        try:
            if not free: raise sqlite3.IntegrityError
            c.execute("INSERT INTO appointments(patient_id,doctor_id,date,time,notes) VALUES(?,?,?,?,?)",
                      (session["uid"], did, m[2], slot["time"], request.form["notes"].strip()[:500]))
            c.commit()
        except sqlite3.IntegrityError:      # اتنين حجزوا في نفس اللحظة: الأول بس اللي ينجح
            c.rollback()
            return show_book(did, "This time is not available. Please choose another one."), 409
        audit("BOOKED", detail=f"doctor {did} {m[2]} {slot['time']}")
        return redirect("/dashboard")
    return show_book(request.args.get("doctor_id", type=int))

def show_book(did, msg=None):
    c = db()
    if did is None or not 0 < did < 2**31:
        return page(BOOK_PAGE, docs=c.execute("SELECT * FROM doctors ORDER BY name").fetchall(), d=None)
    d = c.execute("SELECT * FROM doctors WHERE id=?", (did,)).fetchone()
    if not d: abort(404)
    return page(BOOK_PAGE, msg, d=d, slots=[s for s in upcoming_slots(did) if s["free"]])

@app.route("/appointment/<int:id>/cancel", methods=["POST"])
@login_required()
def cancel(id):
    r = get_appointment(id)
    if r["patient_id"] != session["uid"]: audit("FORBIDDEN", detail=request.path); abort(403)   # صاحب الحجز بس
    if not can_cancel(r): abort(400)
    c = db(); c.execute("UPDATE appointments SET status='cancelled' WHERE id=?", (id,)); c.commit()
    audit("CANCELLED", detail=f"appointment {id}")
    return redirect("/dashboard")

def can_cancel(r): return r["status"] == "booked" and r["date"] > date.today().isoformat()

# ============= MEMBER 6: الصلاحيات (Dashboard + تفاصيل الحجز + صفحة الدكتور) =============
@app.route("/dashboard")
@login_required()
def dash():
    rows = db().execute("SELECT a.*, d.name FROM appointments a JOIN doctors d ON d.id=a.doctor_id "
                        "WHERE a.patient_id=? ORDER BY a.date DESC", (session["uid"],)).fetchall()
    return page("""<h3>My appointments</h3>{% if rows %}<table><tr><th>#</th><th>Date</th><th>Time</th><th>Doctor</th><th>Status</th><th>Details</th></tr>
{% for r in rows %}<tr><td>{{ r.id }}</td><td>{{ r.date }}</td><td>{{ r.time or '-' }}</td><td>{{ r.name }}</td><td>{{ r.status }}</td>
<td><a href="/appointment/{{ r.id }}">view</a></td></tr>{% endfor %}</table>{% else %}<p>No appointments yet.</p>{% endif %}""", rows=rows)

def get_appointment(id):
    """الحجز بيظهر لصاحبه أو لدكتوره بس (منع IDOR)"""
    r = db().execute("SELECT a.*, d.name, u.username AS patient FROM appointments a JOIN doctors d ON d.id=a.doctor_id "
                     "LEFT JOIN users u ON u.id=a.patient_id WHERE a.id=?", (id,)).fetchone() if id < 2**31 else None
    if not r: abort(404)
    owner = r["patient_id"] == session["uid"]
    its_doctor = session["role"] == "doctor" and r["doctor_id"] == session["doctor_id"]
    if not (owner or its_doctor):                       # ownership check
        audit("FORBIDDEN", detail=request.path); abort(403)
    return r

@app.route("/appointment/<int:id>")
@login_required()
def appt(id):
    r = get_appointment(id)                               # get_appointment بيمنع IDOR
    mine = r["patient_id"] == session["uid"]
    is_doc = session["role"] == "doctor" and r["doctor_id"] == session["doctor_id"]
    return page("""<h3>Appointment #{{ r.id }}</h3>
<p>Doctor: {{ r.name }}<br>Patient: {{ r.patient }}<br>Date: {{ r.date }} {{ r.time or '' }}<br>Status: {{ r.status }}<br>Notes: {{ r.notes }}</p>
<h4>Medical notes</h4>
{% if notes %}<ul>{% for n in notes %}<li>{{ n.note }}</li>{% endfor %}</ul>{% else %}<p>No medical notes yet.</p>{% endif %}
{% if is_doc %}<form method="post" action="/appointment/{{ r.id }}/note">{{ csrf() }}
<label>Add a medical note <textarea name="note" maxlength="1000" required></textarea></label><button>Add note</button></form>{% endif %}
{% if cancel %}<form method="post" action="/appointment/{{ r.id }}/cancel">{{ csrf() }}<button>Cancel appointment</button></form>{% endif %}""",
                r=r, notes=medical_notes(id), is_doc=is_doc, cancel=mine and can_cancel(r))      # notes: auto-escaped، من غير |safe

def medical_notes(appt_id):
    return db().execute("SELECT note FROM medical_notes WHERE appointment_id=? ORDER BY id", (appt_id,)).fetchall()

@app.route("/appointment/<int:id>/note", methods=["POST"])
@login_required(role="doctor")                           # الطبيب بس
def add_note(id):
    r = get_appointment(id)                              # ولازم يكون طبيب الحجز ده تحديداً (نفس فحص IDOR)
    note = request.form["note"].strip()[:1000]
    if not note: abort(400)
    c = db(); c.execute("INSERT INTO medical_notes(appointment_id,author_id,note,at) VALUES(?,?,?,?)",
                        (id, session["uid"], note, time.time())); c.commit()
    audit("MEDICAL_NOTE", detail=f"appointment {id}")
    return redirect(f"/appointment/{id}")

@app.route("/doctor")
@login_required(role="doctor")                           # role check
def doctor():
    rows = db().execute("SELECT a.*, u.username AS patient FROM appointments a LEFT JOIN users u ON u.id=a.patient_id "
                        "WHERE a.doctor_id=? ORDER BY a.date DESC", (session["doctor_id"],)).fetchall()
    return page("""<h3>My patients</h3>{% if rows %}<table><tr><th>#</th><th>Patient</th><th>Date</th><th>Time</th><th>Status</th><th>Notes</th></tr>
{% for r in rows %}<tr><td>{{ r.id }}</td><td>{{ r.patient }}</td><td>{{ r.date }}</td><td>{{ r.time or '-' }}</td><td>{{ r.status }}</td><td>{{ r.notes }}</td></tr>
{% endfor %}</table>{% else %}<p>No appointments yet.</p>{% endif %}""", rows=rows)

# =========== MEMBER 7: Security Headers + CSP + صفحات الخطأ + إخفاء السيرفر ===============
CSP = "; ".join([
    "default-src 'none'",         # ممنوع كل حاجة، وبعدين نسمح بالمطلوب بس (ومفيش JavaScript خالص)
    "style-src 'self'",           # الـ CSS من static/style.css بس، من غير unsafe-inline
    "img-src 'self'",
    # التلاتة دول ما بيورثوش من default-src، فلازم يتكتبوا صراحةً
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

@app.after_request
def headers(r):
    r.headers["Content-Security-Policy"] = CSP
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    r.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    r.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.endpoint != "static": r.headers["Cache-Control"] = "no-store"     # بيانات المرضى ما تتخزنش في المتصفح
    if HTTPS: r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r

class QuietHandler(WSGIRequestHandler):
    """بدل Server: Werkzeug/x Python/y"""
    def version_string(self): return "web"

ERRORS = {400: "Bad request. Please go back, reload the page and try again.", 403: "You are not allowed to view this page.",
          404: "Page not found.", 405: "Method not allowed.", 413: "Request too large.", 500: "Something went wrong."}

def show_error(code):
    return lambda e: (page("", ERRORS[code]), code)      # لا نكشف تفاصيل
for _code in ERRORS: app.register_error_handler(_code, show_error(_code))

# =====================================================================================
def print_log():
    """python app_secure.py log  ->  آخر 50 حدث"""
    for r in connect().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50"):
        print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["at"])), r["event"], r["username"] or "-", r["ip"], r["detail"])

if __name__ == "__main__":
    init()
    if sys.argv[1:] == ["log"]: print_log(); sys.exit()
    ctx = "adhoc" if HTTPS else None   # يحتاج: pip install cryptography
    app.run(debug=False, port=5001, ssl_context=ctx, request_handler=QuietHandler)
