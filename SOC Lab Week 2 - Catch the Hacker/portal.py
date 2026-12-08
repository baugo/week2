#!/usr/bin/env python3
"""BAU Grade Portal: a small school website that writes logs and sends them
to the class Splunk. Week 2 of the SOC Lab: "Catch the hacker".

Start it with 1-START-PORTAL.bat (or: python portal.py), then open
http://localhost:8091 in the browser. Nothing to install (Python 3.8+).

Logs go to two files next to this script and to Splunk (index=students):
  access.log  one line for every page someone opens
  app.log     one line for every important action (log in, wrong password,
              grade changed, ...)
"""
import json
import os
import queue
import secrets
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# ---------------------------------------------------------------------------
# STEP 6 (the fix): lock an account after this many wrong passwords in a row.
# 0 means "never lock", so a hacker can guess forever. Change it to 5.
LOCK_AFTER = 0
LOCK_MINUTES = 5
# ---------------------------------------------------------------------------

PORT = int(os.environ.get("PORT", "8091"))
HERE = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = HERE  # moves to the user's profile if this folder is read-only
HEC_URL = os.environ.get("SPLUNK_HEC_URL", "http://133.10.1.2:852/services/collector/event")
TOKEN_FILE = "hec-token.txt"
STUDENT = os.environ.get("STUDENT", "")

# The school's accounts. The teacher picked a weak password...
USERS = {
    "ali":      {"password": "ali2026",  "role": "student", "name": "Ali Kaya"},
    "zeynep":   {"password": "zey2026",  "role": "student", "name": "Zeynep Demir"},
    "mr.smith": {"password": "sunshine", "role": "teacher", "name": "Mr. Smith"},
}
COURSES = ["CYS 7500 SOC Operations", "Networks", "Python"]
GRADES = {
    "ali":    {"CYS 7500 SOC Operations": "F", "Networks": "C", "Python": "B"},
    "zeynep": {"CYS 7500 SOC Operations": "A", "Networks": "B", "Python": "A"},
}
ALLOWED_GRADES = ["A", "B", "C", "D", "F"]

SESSIONS = {}   # cookie value -> username
FEED = []       # recent events for the Security Monitor page
FEED_NEXT = [1]
FAILS = {}      # username -> wrong passwords in a row
LOCKED = {}     # username -> time when the lock ends
lock = threading.Lock()


# -- Splunk token -------------------------------------------------------------
def find_token():
    token = os.environ.get("SPLUNK_HEC_TOKEN", "").strip()
    if token:
        return token
    # This folder, then the folder above it (last week's project folder).
    for folder in (HERE, os.path.dirname(HERE), LOG_DIR):
        try:
            with open(os.path.join(folder, TOKEN_FILE), encoding="utf-8-sig") as f:
                token = f.read().strip()
            if token:
                return token
        except OSError:
            pass
    return ""


def ask_token():
    print()
    print("No Splunk token found. Open SPLUNK LOGIN.txt in this folder and copy the token.")
    print("Paste it here with a RIGHT-CLICK, then press Enter.")
    token = input("Splunk token (or just press Enter to skip): ").strip()
    if token:
        try:
            with open(os.path.join(LOG_DIR, TOKEN_FILE), "w", encoding="utf-8") as f:
                f.write(token + "\n")
            print("Saved in", TOKEN_FILE, "- you won't be asked again.")
        except OSError:
            print("Could not save the token, it is used only this time.")
    return token


HEC_TOKEN = ""


# -- Logging ------------------------------------------------------------------
def now_iso():
    dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


_to_splunk = queue.Queue(maxsize=20000)
_splunk_ok = {"sent": 0, "failed": 0, "warned": False}


def _sender():
    """Sends log lines to Splunk in the background."""
    while True:
        kind, record = _to_splunk.get()
        payload = json.dumps({
            "time": time.time(),
            "host": STUDENT,
            "source": "grade-portal:" + kind,
            "sourcetype": "student:app",
            "index": "students",
            "event": record,
        }).encode()
        req = urllib.request.Request(HEC_URL, data=payload, method="POST",
                                     headers={"Authorization": "Splunk " + HEC_TOKEN})
        try:
            urllib.request.urlopen(req, timeout=5).read()
            _splunk_ok["sent"] += 1
        except Exception as e:  # network down, wrong token, ...
            _splunk_ok["failed"] += 1
            if not _splunk_ok["warned"]:
                _splunk_ok["warned"] = True
                print("!! Could not send logs to Splunk:", e)
                print("!! Check the token in hec-token.txt. Logs are still saved in the .log files.")


def log(kind, record):
    """kind is "access" or "app". Writes <kind>.log and sends it to Splunk."""
    record = dict({"timestamp": now_iso(), "student": STUDENT, "log": kind}, **record)
    try:
        with lock, open(os.path.join(LOG_DIR, kind + ".log"), "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except OSError:
        pass  # never stop the website because a log file can't be written
    if HEC_TOKEN:
        try:
            _to_splunk.put_nowait((kind, record))
        except queue.Full:
            pass


# -- Pages --------------------------------------------------------------------
STYLE = """
body{font-family:Segoe UI,system-ui,sans-serif;background:#eef1f7;margin:0;color:#1c2d5a}
header{background:#1c2d5a;color:#fff;padding:16px 28px;font-size:20px;font-weight:700}
main{max-width:720px;margin:32px auto;background:#fff;border-radius:14px;padding:28px 32px;
box-shadow:0 4px 18px rgba(0,0,0,.08)}
input,select,button{font:inherit;padding:8px 10px;border-radius:8px;border:1px solid #b8c0d6}
button{background:#1c2d5a;color:#fff;border:0;cursor:pointer;padding:9px 18px}
table{border-collapse:collapse;width:100%;margin:12px 0}
td,th{border-bottom:1px solid #e3e7f0;padding:8px;text-align:left}
.err{background:#fde8e8;color:#9b1c1c;padding:10px 14px;border-radius:8px}
.hint{color:#5b6785;font-size:14px}
.grade{font-weight:800;font-size:18px}
a{color:#1c2d5a}
"""


def page(title, body, user=None):
    who = ""
    if user:
        who = ('<span style="float:right;font-size:15px;font-weight:400">%s &middot; '
               '<a style="color:#fff" href="/logout">Log out</a></span>' % escape(USERS[user]["name"]))
    return ("<!doctype html><html><head><meta charset='utf-8'><title>%s</title><style>%s</style></head>"
            "<body><header>BAU Grade Portal %s</header><main>%s</main></body></html>"
            % (escape(title), STYLE, who, body))


def login_page(error=""):
    err = '<p class="err">%s</p>' % escape(error) if error else ""
    return page("Log in", """
<h2>Log in</h2>%s
<form method="post" action="/login">
<p><label>Username<br><input name="username" autofocus></label></p>
<p><label>Password<br><input name="password" type="password"></label></p>
<p><button>Log in</button></p>
</form>
<p class="hint">Test account for you: <b>ali</b> / <b>ali2026</b></p>
<p class="hint">Watch your portal live: <a href="/monitor">Security Monitor</a></p>""" % err)


def grades_page(user, message=""):
    info = USERS[user]
    msg = '<p class="err" style="background:#e5f6ea;color:#14532d">%s</p>' % escape(message) if message else ""
    if info["role"] == "student":
        rows = "".join("<tr><td>%s</td><td class='grade'>%s</td></tr>" % (escape(c), escape(g))
                       for c, g in GRADES[user].items())
        return page("My grades", "<h2>My grades</h2>%s<table><tr><th>Course</th><th>Grade</th></tr>%s</table>"
                    % (msg, rows), user)
    rows = ""
    for student, grades in GRADES.items():
        for course, grade in grades.items():
            rows += "<tr><td>%s</td><td>%s</td><td class='grade'>%s</td></tr>" % (
                escape(USERS[student]["name"]), escape(course), escape(grade))
    options_s = "".join("<option value='%s'>%s</option>" % (s, escape(USERS[s]["name"])) for s in GRADES)
    options_c = "".join("<option>%s</option>" % escape(c) for c in COURSES)
    options_g = "".join("<option>%s</option>" % g for g in ALLOWED_GRADES)
    return page("All grades", """<h2>All grades (teacher)</h2>%s
<table><tr><th>Student</th><th>Course</th><th>Grade</th></tr>%s</table>
<h3>Change a grade</h3>
<form method="post" action="/grade">
<select name="student">%s</select> <select name="course">%s</select> <select name="grade">%s</select>
<button>Save</button></form>""" % (msg, rows, options_s, options_c, options_g), user)


def _load_monitor():
    try:
        with open(os.path.join(HERE, "monitor.html"), encoding="utf-8") as f:
            return f.read()
    except OSError:
        return page("Monitor", "<p>monitor.html is missing from the portal folder.</p>")


MONITOR = _load_monitor()


# -- The web server -----------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # we write our own logs
        pass

    def src_ip(self):
        return self.client_address[0]

    def user(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                with lock:
                    return SESSIONS.get(value)
        return None

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 < n <= 65536:
            return {}
        data = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        return {k: v[0] for k, v in data.items()}

    def send(self, status, html="", headers=None, ctype="text/html; charset=utf-8"):
        data = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
        self.status, self.size = status, len(data)

    def redirect(self, where, headers=None):
        h = {"Location": where}
        h.update(headers or {})
        self.send(303, "", h)

    def event(self, name, **fields):
        """An important action: goes to app.log, Splunk and the Security Monitor."""
        record = dict({"event": name, "src_ip": self.src_ip(),
                       "user_agent": self.headers.get("User-Agent", "-"),
                       "request_id": self.rid}, **fields)
        log("app", record)
        with lock:
            FEED.append(dict(record, id=FEED_NEXT[0]))
            FEED_NEXT[0] += 1
            del FEED[:-300]

    def handle_request(self):
        self.rid = uuid.uuid4().hex[:12]
        self.status, self.size = 500, 0
        start = time.perf_counter()
        path = urlsplit(self.path).path
        try:
            self.route(path)
        except Exception as e:
            self.event("server_error", error=type(e).__name__)
            if not self.size:
                self.send(500, page("Error", "<p>Something went wrong.</p>"))
        if path == "/api/feed":
            return  # the monitor asks twice a second: don't fill the logs with it
        log("access", {
            "src_ip": self.src_ip(), "method": self.command, "path": path,
            "status": self.status, "bytes": self.size,
            "duration_ms": round((time.perf_counter() - start) * 1000, 1),
            "user": self.user() or "-", "user_agent": self.headers.get("User-Agent", "-"),
            "request_id": self.rid,
        })

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def route(self, path):
        user = self.user()
        if path == "/" and self.command == "GET":
            return self.redirect("/grades") if user else self.send(200, login_page())
        if path == "/login" and self.command == "POST":
            return self.login()
        if path == "/logout":
            return self.redirect("/", {"Set-Cookie": "session=; Max-Age=0; Path=/"})
        if path == "/grades" and self.command == "GET":
            if not user:
                return self.redirect("/")
            self.event("grades_viewed", user=user)
            return self.send(200, grades_page(user))
        if path == "/grade" and self.command == "POST":
            return self.change_grade(user)
        if path == "/monitor" and self.command == "GET":
            return self.send(200, MONITOR)
        if path == "/api/feed" and self.command == "GET":
            return self.feed()
        if path == "/favicon.ico":
            return self.send(404)
        return self.send(404, page("Not found", "<p>This page doesn't exist. <a href='/'>Home</a></p>"))

    def feed(self):
        after = parse_qs(urlsplit(self.path).query).get("after", [""])[0]
        with lock:
            last = FEED_NEXT[0] - 1
            events = [e for e in FEED if after.isdigit() and e["id"] > int(after)]
        body = json.dumps({"events": events, "last": last, "lock_after": LOCK_AFTER,
                           "ali": GRADES["ali"]["CYS 7500 SOC Operations"]})
        return self.send(200, body, ctype="application/json")

    def login(self):
        f = self.form()
        username = f.get("username", "").strip().lower()[:64]
        password = f.get("password", "")
        now = time.time()
        with lock:
            until = LOCKED.get(username, 0)
        if until > now:
            self.event("login_blocked", user=username, reason="account_locked")
            return self.send(403, login_page("This account is locked for a few minutes. Too many wrong passwords."))
        if username not in USERS or USERS[username]["password"] != password:
            reason = "unknown_user" if username not in USERS else "bad_password"
            with lock:
                FAILS[username] = FAILS.get(username, 0) + 1
                fails = FAILS[username]
                locked_now = LOCK_AFTER > 0 and fails >= LOCK_AFTER and username in USERS
                if locked_now:
                    LOCKED[username] = now + LOCK_MINUTES * 60
                    FAILS[username] = 0
            self.event("login_failure", user=username or "-", reason=reason, failures_in_a_row=fails)
            if locked_now:
                self.event("account_locked", user=username, minutes=LOCK_MINUTES, failures=fails)
            return self.send(401, login_page("Wrong username or password."))
        with lock:
            FAILS[username] = 0
            token = secrets.token_hex(16)
            SESSIONS[token] = username
        self.event("login_success", user=username, role=USERS[username]["role"])
        return self.redirect("/grades", {"Set-Cookie": "session=%s; HttpOnly; Path=/; SameSite=Lax" % token})

    def change_grade(self, user):
        if not user:
            self.event("access_denied", user="-", action="change_grade", reason="not_logged_in")
            return self.redirect("/")
        if USERS[user]["role"] != "teacher":
            self.event("access_denied", user=user, action="change_grade", reason="not_a_teacher")
            return self.send(403, page("Not allowed", "<p class='err'>Only teachers can change grades.</p>", user))
        f = self.form()
        student, course, grade = f.get("student", ""), f.get("course", ""), f.get("grade", "")
        if student not in GRADES or course not in COURSES or grade not in ALLOWED_GRADES:
            return self.send(400, grades_page(user, "Pick a student, a course and a grade."))
        with lock:
            old = GRADES[student].get(course, "-")
            GRADES[student][course] = grade
        self.event("grade_changed", user=user, student=student, course=course, old_grade=old, new_grade=grade)
        return self.send(200, grades_page(user, "Saved: %s now has %s in %s (was %s)."
                                          % (USERS[student]["name"], grade, course, old)))


def pick_log_dir():
    """This folder if we may write here, else a folder in the user's profile."""
    for folder in (HERE, os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "GradePortal")):
        try:
            os.makedirs(folder, exist_ok=True)
            with open(os.path.join(folder, "app.log"), "a", encoding="utf-8"):
                pass
            return folder
        except OSError:
            continue
    return HERE


def main():
    global STUDENT, HEC_TOKEN, LOG_DIR
    print("=" * 60)
    print(" BAU Grade Portal  -  SOC Lab week 2: Catch the hacker")
    print("=" * 60)
    while not STUDENT:
        STUDENT = "".join(input("Your name (one word, e.g. ayse.k): ").split()).lower()
    LOG_DIR = pick_log_dir()
    HEC_TOKEN = find_token() or ask_token()
    if HEC_TOKEN:
        threading.Thread(target=_sender, daemon=True).start()
        where = "Splunk (index=students host=%s) and the .log files" % STUDENT
    else:
        where = "the .log files only (no Splunk token)"
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        print()
        print("Port %d is busy: the portal is probably already running in another window." % PORT)
        input("Press Enter to close.")
        return
    print()
    print("The portal is running. Open this in your browser:  http://localhost:%d" % PORT)
    print("Logs go to:", where)
    if LOG_DIR != HERE:
        print("This folder is read-only, so app.log and access.log are in:", LOG_DIR)
    print("Lock after wrong passwords:", LOCK_AFTER if LOCK_AFTER > 0 else "OFF (never locks)")
    print()
    print("Live attack view:  http://localhost:%d/monitor" % PORT)
    print("Keep this window open. To stop the portal, close this window.")
    log("app", {"event": "portal_started", "lock_after": LOCK_AFTER})
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
