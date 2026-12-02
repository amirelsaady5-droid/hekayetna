import os, sys, sqlite3, uuid, time, secrets, datetime as dt
from functools import wraps
from zoneinfo import ZoneInfo
import requests
from flask import (Flask, g, request, session, redirect, jsonify,
                   render_template, send_from_directory, abort)
from werkzeug.security import generate_password_hash, check_password_hash
from apscheduler.schedulers.background import BackgroundScheduler

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", os.path.join(BASE, "data"))
UP = os.path.join(DATA, "uploads")
os.makedirs(UP, exist_ok=True)
DB = os.path.join(DATA, "app.db")
TZ = ZoneInfo("Africa/Cairo")
TG_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TG_CHATS = [c.strip() for c in os.environ.get("TELEGRAM_CHAT_IDS", "").split(",") if c.strip()]
EXT = {"jpg", "jpeg", "png", "webp", "gif", "heic"}

app = Flask(__name__)
app.config.update(
    MAX_CONTENT_LENGTH=100 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=dt.timedelta(days=30),
)
_kf = os.path.join(DATA, "secret.key")
if not os.path.exists(_kf):
    open(_kf, "w").write(secrets.token_hex(32))
app.secret_key = os.environ.get("SECRET_KEY") or open(_kf).read()

SCHEMA = """
create table if not exists users(name text primary key, pw text not null);
create table if not exists settings(k text primary key, v text);
create table if not exists days(id integer primary key, name text, date text, type text);
create table if not exists tl(id integer primary key, date text, title text, text text);
create table if not exists notes(id integer primary key, user text, text text, at integer);
create table if not exists photos(id integer primary key, file text, user text, at integer);
"""

def init_db():
    c = sqlite3.connect(DB); c.executescript(SCHEMA); c.commit(); c.close()

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "u" not in session:
            return (jsonify(error="login"), 401) if request.path.startswith("/api") else redirect("/login")
        return f(*a, **k)
    return w

_fails = {}
@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        now = time.time()
        _fails[ip] = [t for t in _fails.get(ip, []) if now - t < 600]
        if len(_fails[ip]) >= 5:
            err = "محاولات كتير، جرّب بعد شوية"
        else:
            r = db().execute("select * from users where name=?", (request.form.get("u", "").strip(),)).fetchone()
            if r and check_password_hash(r["pw"], request.form.get("p", "")):
                session.clear(); session["u"] = r["name"]; session.permanent = True
                return redirect("/")
            _fails[ip].append(now); err = "الاسم أو كلمة السر غلط"
    return render_template("login.html", err=err)

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/")
@login_required
def index():
    return render_template("index.html", me=session["u"])

@app.route("/uploads/<path:f>")
@login_required
def uploads(f):
    return send_from_directory(UP, f)

@app.route("/api/state")
@login_required
def state():
    d = db()
    s = {"n1": "أنا", "n2": "حبيبتي", "start": ""}
    s.update({r["k"]: r["v"] for r in d.execute("select * from settings")})
    return jsonify(
        settings=s,
        days=[dict(r) for r in d.execute("select * from days")],
        tl=[dict(r) for r in d.execute("select * from tl order by date")],
        notes=[dict(r) for r in d.execute("select * from notes order by id")],
        photos=[r["file"] for r in d.execute("select file from photos order by id desc")],
    )

def jd():
    return request.get_json(silent=True) or {}

def valid_date(s):
    try: dt.date.fromisoformat(s); return True
    except Exception: return False

@app.post("/api/settings")
@login_required
def settings():
    for k, v in jd().items():
        if k in ("n1", "n2", "start") and isinstance(v, str) and len(v) <= 100 and (k != "start" or v == "" or valid_date(v)):
            db().execute("insert or replace into settings values(?,?)", (k, v))
    db().commit(); return jsonify(ok=True)

@app.post("/api/days")
@login_required
def add_day():
    j = jd(); n = str(j.get("name", "")).strip()[:100]
    if not n or not valid_date(str(j.get("date", ""))): abort(400)
    db().execute("insert into days(name,date,type) values(?,?,?)", (n, j["date"], str(j.get("type", ""))[:30]))
    db().commit(); return jsonify(ok=True)

@app.delete("/api/days/<int:i>")
@login_required
def del_day(i):
    db().execute("delete from days where id=?", (i,)); db().commit(); return jsonify(ok=True)

@app.post("/api/tl")
@login_required
def add_tl():
    j = jd(); t = str(j.get("title", "")).strip()[:150]
    if not t or not valid_date(str(j.get("date", ""))): abort(400)
    db().execute("insert into tl(date,title,text) values(?,?,?)", (j["date"], t, str(j.get("text", ""))[:500]))
    db().commit(); return jsonify(ok=True)

@app.post("/api/notes")
@login_required
def add_note():
    t = str(jd().get("text", "")).strip()[:2000]
    if not t: abort(400)
    db().execute("insert into notes(user,text,at) values(?,?,?)", (session["u"], t, int(time.time() * 1000)))
    db().commit(); return jsonify(ok=True)

@app.post("/api/photos")
@login_required
def add_photos():
    for f in request.files.getlist("photos"):
        ext = (f.filename or "").rsplit(".", 1)[-1].lower()
        if ext not in EXT: continue
        name = uuid.uuid4().hex + "." + ext
        f.save(os.path.join(UP, name))
        db().execute("insert into photos(file,user,at) values(?,?,?)", (name, session["u"], int(time.time())))
    db().commit(); return jsonify(ok=True)

def tg(text):
    if not TG_TOKEN or not TG_CHATS:
        return False, "حط TELEGRAM_TOKEN و TELEGRAM_CHAT_IDS الأول"
    ok = True
    for c in TG_CHATS:
        try:
            r = requests.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                              json={"chat_id": c, "text": text}, timeout=10)
            ok = ok and r.ok
        except requests.RequestException:
            ok = False
    return ok, "" if ok else "تليجرام رفض الرسالة، راجع التوكن والـ chat id"

@app.post("/api/test-notify")
@login_required
def test_notify():
    ok, e = tg("اختبار حكايتنا 💗 الإشعارات شغالة")
    return jsonify(ok=ok, error=e)

def next_date(d, today):
    for y in (today.year, today.year + 1):
        try: n = dt.date(y, d.month, d.day)
        except ValueError: n = dt.date(y, 2, 28)
        if n >= today: return n

def notify_job():
    today = dt.datetime.now(TZ).date()
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    rows = c.execute("select * from days").fetchall(); c.close()
    for r in rows:
        left = (next_date(dt.date.fromisoformat(r["date"]), today) - today).days
        if left == 0: tg(f"النهاردة يوم مهم 💗\n{r['name']}")
        elif left == 1: tg(f"بكرة {r['name']} 💗")
        elif left == 7: tg(f"فاضل أسبوع على {r['name']} 💗")

init_db()
if not os.environ.get("NO_SCHED"):
    sch = BackgroundScheduler(timezone=TZ)
    sch.add_job(notify_job, "cron", hour=9, minute=0)
    sch.start()

if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "adduser":
        c = sqlite3.connect(DB)
        c.execute("insert or replace into users values(?,?)", (sys.argv[2], generate_password_hash(sys.argv[3])))
        c.commit(); print("تم:", sys.argv[2])
    else:
        app.run(debug=True)
