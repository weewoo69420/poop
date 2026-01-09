import os
import re
import subprocess
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
import pymysql
from werkzeug.middleware.proxy_fix import ProxyFix

APP_HOST = os.environ.get("CIDPANEL_HOST", "127.0.0.1")
APP_PORT = int(os.environ.get("CIDPANEL_PORT", "5055"))

DB_HOST = os.environ.get("FPBX_DB_HOST", "127.0.0.1")
DB_USER = os.environ.get("FPBX_DB_USER", "root")
DB_PASS = os.environ.get("FPBX_DB_PASS", "")
DB_NAME = os.environ.get("FPBX_DB_NAME", "asterisk")

# Default to your Mystic route
DEFAULT_ROUTE_ID = int(os.environ.get("CIDPANEL_ROUTE_ID", "4"))

# Simple panel auth (swap for proper users later)
PANEL_PASSWORD = os.environ.get("CIDPANEL_PASSWORD", "changeme")
FLASK_SECRET = os.environ.get("FLASK_SECRET", "change-me-too")

# CallerID validation:
# Accept either:
# - NANPA 11 digits starting with 1 (1207....)
# - 10 digits (207....) if you ever want that later
CID_RE = re.compile(r"^(1\d{10}|\d{10})$")

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1, x_prefix=1)
app.config["SESSION_COOKIE_PATH"] = "/cid"
app.secret_key = FLASK_SECRET


def db():
    return pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authed"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def fwconsole_reload():
    # Needs sudoers rule
    subprocess.check_call(["sudo", "/usr/sbin/fwconsole", "reload"])


@app.get("/login")
def login():
    return render_template("login.html")


@app.post("/login")
def login_post():
    pw = request.form.get("password", "")
    if pw == PANEL_PASSWORD:
        session["authed"] = True
        return redirect(url_for("index"))
    flash("Wrong password.")
    return redirect(url_for("login"))


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def index():
    route_id = int(request.args.get("route_id", DEFAULT_ROUTE_ID))

    with db() as conn:
        with conn.cursor() as cur:
            # routes
            cur.execute("SELECT route_id, name, outcid, outcid_mode FROM outbound_routes ORDER BY route_id ASC")
            routes = cur.fetchall()

            # selected route
            cur.execute("SELECT route_id, name, outcid, outcid_mode FROM outbound_routes WHERE route_id=%s", (route_id,))
            route = cur.fetchone()

            # callerid options
            cur.execute("SELECT id, label, callerid FROM callerid_pool WHERE active=1 ORDER BY label ASC")
            pool = cur.fetchall()

            # last changes (nice for sanity)
            cur.execute("SELECT changed_at, route_id, old_outcid, new_outcid, ip FROM callerid_audit ORDER BY id DESC LIMIT 10")
            audit = cur.fetchall()

    if not route:
        flash(f"Route {route_id} not found.")
        route = {"route_id": route_id, "name": "Unknown", "outcid": "", "outcid_mode": ""}

    return render_template("index.html", routes=routes, route=route, pool=pool, audit=audit)


@app.post("/apply")
@login_required
def apply():
    route_id = int(request.form.get("route_id", DEFAULT_ROUTE_ID))
    selected = (request.form.get("callerid") or "").strip()

    # Normalize
    selected = selected.replace("+", "").replace(" ", "").replace("-", "")

    if not CID_RE.match(selected):
        flash("CallerID must be 11 digits starting with 1 (or 10 digits).")
        return redirect(url_for("index", route_id=route_id))

    # Optional: force NANPA 11 digits only
    if len(selected) == 10:
        selected = "1" + selected

    ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT outcid, name FROM outbound_routes WHERE route_id=%s", (route_id,))
            row = cur.fetchone()
            if not row:
                flash("Route not found.")
                return redirect(url_for("index"))

            old = row.get("outcid") or ""
            name = row.get("name") or f"route {route_id}"

            # IMPORTANT: update outcid
            cur.execute("UPDATE outbound_routes SET outcid=%s WHERE route_id=%s", (selected, route_id))

            # audit log
            cur.execute(
                "INSERT INTO callerid_audit (route_id, old_outcid, new_outcid, ip, note) VALUES (%s,%s,%s,%s,%s)",
                (route_id, old, selected, ip, f"Changed via CIDPanel on {name}")
            )

    # Apply to dialplan
    try:
        fwconsole_reload()
    except Exception as e:
        flash(f"Updated DB but reload failed: {e}")
        return redirect(url_for("index", route_id=route_id))

    flash(f"CallerID updated for route {route_id} → {selected}")
    return redirect(url_for("index", route_id=route_id))


if __name__ == "__main__":
    app.run(host=APP_HOST, port=APP_PORT)
