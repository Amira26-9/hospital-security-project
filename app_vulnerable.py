# ⚠️ نسخة فيها ثغرات عن قصد - للتجربة على جهازك فقط
import sqlite3, os
from flask import Flask, request, session, redirect, render_template_string

app = Flask(__name__)
app.secret_key = "123"          # ضعيف عن قصد
DB = "hospital_vuln.db"

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init():
    if os.path.exists(DB): return
    c = db()
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, doctor_id INTEGER);
    CREATE TABLE doctors(id INTEGER PRIMARY KEY, name TEXT, specialty TEXT);
    CREATE TABLE appointments(id INTEGER PRIMARY KEY, patient_id INTEGER, doctor_id INTEGER, date TEXT, notes TEXT);
    INSERT INTO doctors VALUES (1,'Dr. Ahmed','Cardiology'),(2,'Dr. Sara','Dermatology'),(3,'Dr. Omar','Neurology');
    INSERT INTO users VALUES (1,'doctor1','doctor123','doctor',1),(2,'patient1','pass123','patient',NULL),(3,'patient2','pass456','patient',NULL);
    INSERT INTO appointments VALUES (1,2,1,'2026-01-10','Chest pain checkup'),(2,3,1,'2026-01-11','Private: diabetes follow-up');
    """); c.commit()

L = """<!doctype html><title>City Hospital</title><body style="font-family:sans-serif;max-width:700px;margin:20px auto">
<h2>🏥 City Hospital</h2><nav><a href="/">Home</a> | <a href="/search">Search</a> |
{% if session.uid %}<a href="/dashboard">Dashboard</a> | <a href="/book">Book</a> |
{% if session.role=='doctor' %}<a href="/doctor">Doctor</a> | {% endif %}<a href="/logout">Logout</a>
{% else %}<a href="/login">Login</a> | <a href="/register">Register</a>{% endif %}</nav><hr>"""
def page(body, **k): return render_template_string(L + body, **k)

@app.route("/")
def home(): return page("<p>Welcome to the appointment portal.</p>")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        try:
            c = db(); c.execute("INSERT INTO users(username,password,role) VALUES(?,?,'patient')",
                                (request.form["username"], request.form["password"])); c.commit()
            return redirect("/login")
        except Exception as e: return page("Error: {{e}}", e=e)
    return page('<form method=post>User <input name=username><br>Pass <input name=password type=password><br><button>Register</button></form>')

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        q = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (u, p)   # SQLi
        try: r = db().execute(q).fetchone()
        except Exception as e: return page("SQL error: {{e}}<br>{{q}}", e=e, q=q)
        if r:
            session.update(uid=r["id"], role=r["role"], doctor_id=r["doctor_id"]); return redirect("/dashboard")
        return page("Wrong credentials")      # لا يوجد lockout
    return page('<form method=post>User <input name=username><br>Pass <input name=password type=password><br><button>Login</button></form>')

@app.route("/logout")
def logout(): session.clear(); return redirect("/")

@app.route("/dashboard")
def dash():
    if "uid" not in session: return redirect("/login")
    rows = db().execute("SELECT a.id,a.date,d.name FROM appointments a JOIN doctors d ON d.id=a.doctor_id WHERE a.patient_id=?", (session["uid"],)).fetchall()
    return page("<h3>My appointments</h3>{% for r in rows %}<p>#{{r.id}} {{r.date}} - {{r.name}} <a href='/appointment/{{r.id}}'>view</a></p>{% endfor %}", rows=rows)

@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = "SELECT * FROM doctors WHERE name LIKE '%" + q + "%' OR specialty LIKE '%" + q + "%'"   # SQLi
    try: rows = db().execute(sql).fetchall()
    except Exception as e: return page("SQL error: {{e}}", e=e)
    return page("<form>Search <input name=q><button>Go</button></form>{% for r in rows %}<p>{{r.name}} - {{r.specialty}}</p>{% endfor %}", rows=rows)

@app.route("/book", methods=["GET", "POST"])
def book():
    if "uid" not in session: return redirect("/login")
    c = db()
    if request.method == "POST":
        c.execute("INSERT INTO appointments(patient_id,doctor_id,date,notes) VALUES(?,?,?,?)",
                  (session["uid"], request.form["doctor_id"], request.form["date"], request.form["notes"])); c.commit()
        return redirect("/dashboard")
    docs = c.execute("SELECT * FROM doctors").fetchall()
    return page("<form method=post>Doctor <select name=doctor_id>{% for d in docs %}<option value={{d.id}}>{{d.name}}</option>{% endfor %}</select><br>Date <input name=date type=date><br>Notes <textarea name=notes></textarea><br><button>Book</button></form>", docs=docs)

@app.route("/appointment/<int:id>")      # IDOR: لا يوجد فحص ملكية
def appt(id):
    if "uid" not in session: return redirect("/login")
    r = db().execute("SELECT * FROM appointments WHERE id=?", (id,)).fetchone()
    if not r: return "Not found", 404
    return page("<h3>Appointment #{{r.id}}</h3>Patient: {{r.patient_id}}<br>Date: {{r.date}}<br>Notes: {{r.notes|safe}}", r=r)   # XSS

@app.route("/doctor")                    # لا يوجد فحص role
def doctor():
    if "uid" not in session: return redirect("/login")
    rows = db().execute("SELECT * FROM appointments WHERE doctor_id=?", (session.get("doctor_id") or 1,)).fetchall()
    return page("<h3>My patients</h3>{% for r in rows %}<p>#{{r.id}} {{r.date}}: {{r.notes|safe}}</p>{% endfor %}", rows=rows)

if __name__ == "__main__":
    init(); app.run(debug=True, port=5000)
