#!/usr/bin/env python3
"""TVA Manager Pro — Version en ligne avec authentification."""
import json, os, re, secrets
from pathlib import Path
from datetime import datetime
from functools import wraps
from flask import Flask, request, jsonify, send_file, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

# ── Config ──
BASE_DIR = Path(__file__).parent
DATA_FILE = BASE_DIR / "data.json"
USERS_FILE = BASE_DIR / "users.json"

app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

MOIS_FR = ['Janvier','Fevrier','Mars','Avril','Mai','Juin',
           'Juillet','Aout','Septembre','Octobre','Novembre','Decembre']

# ══════════════════════════════════════
#  DATA
# ══════════════════════════════════════

def load_data():
    if not DATA_FILE.exists():
        save_data({"clients_master": [], "monthly_data": []})
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_data(data):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def load_users():
    if not USERS_FILE.exists():
        # Create default admin account
        default_users = [
            {"username": "admin", "password": generate_password_hash("admin"), "role": "admin", "display": "Administrateur"},
            {"username": "pg", "password": generate_password_hash("pg2026"), "role": "ec", "display": "Expert PG"},
            {"username": "tj", "password": generate_password_hash("tj2026"), "role": "ec", "display": "Expert TJ"},
        ]
        save_users(default_users)
        return default_users
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, ensure_ascii=False, indent=2)

def recompute_status(c):
    me  = c.get("mail_envoye","")
    rep = c.get("reponse","")
    tr  = c.get("traite","")
    if me.upper() == "X":
        c["status"] = "na"
    elif "ok" in tr.lower():
        c["status"] = "done"
    elif rep and rep not in ["0","None",""]:
        c["status"] = "in_progress"
    elif me and me not in ["0","None",""]:
        c["status"] = "mail_sent"
    else:
        c["status"] = "todo"

# ══════════════════════════════════════
#  AUTH
# ══════════════════════════════════════

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Non authentifie"}), 401
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated

@app.route("/login", methods=["GET"])
def login_page():
    return send_file(BASE_DIR / "login.html")

@app.route("/api/login", methods=["POST"])
def api_login():
    body = request.json
    username = body.get("username", "").strip().lower()
    password = body.get("password", "")
    users = load_users()
    for u in users:
        if u["username"] == username and check_password_hash(u["password"], password):
            session["user"] = username
            session["role"] = u["role"]
            session["display"] = u["display"]
            return jsonify({"ok": True, "user": username, "role": u["role"], "display": u["display"]})
    return jsonify({"ok": False, "error": "Identifiants incorrects"}), 401

@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})

@app.route("/api/me")
@login_required
def api_me():
    return jsonify({"user": session["user"], "role": session["role"], "display": session["display"]})

@app.route("/api/users", methods=["GET"])
@login_required
def api_users_list():
    if session.get("role") != "admin":
        return jsonify({"error": "Acces refuse"}), 403
    users = load_users()
    return jsonify([{"username": u["username"], "role": u["role"], "display": u["display"]} for u in users])

@app.route("/api/users", methods=["POST"])
@login_required
def api_users_manage():
    if session.get("role") != "admin":
        return jsonify({"error": "Acces refuse"}), 403
    body = request.json
    action = body.get("action")
    users = load_users()

    if action == "add":
        username = body["username"].strip().lower()
        if any(u["username"] == username for u in users):
            return jsonify({"ok": False, "error": "Ce nom d'utilisateur existe deja"})
        users.append({
            "username": username,
            "password": generate_password_hash(body["password"]),
            "role": body.get("role", "ec"),
            "display": body.get("display", username)
        })
        save_users(users)
        return jsonify({"ok": True})

    elif action == "delete":
        username = body["username"]
        if username == "admin":
            return jsonify({"ok": False, "error": "Impossible de supprimer admin"})
        users = [u for u in users if u["username"] != username]
        save_users(users)
        return jsonify({"ok": True})

    elif action == "reset_password":
        username = body["username"]
        for u in users:
            if u["username"] == username:
                u["password"] = generate_password_hash(body["new_password"])
                break
        save_users(users)
        return jsonify({"ok": True})

    return jsonify({"ok": False, "error": "Action inconnue"})

# ══════════════════════════════════════
#  PAGES
# ══════════════════════════════════════

@app.route("/")
@login_required
def index():
    return send_file(BASE_DIR / "index.html")

# ══════════════════════════════════════
#  API — DATA
# ══════════════════════════════════════

@app.route("/api/data")
@login_required
def api_data():
    return jsonify(load_data())

@app.route("/api/update_client", methods=["POST"])
@login_required
def api_update_client():
    body = request.json
    data = load_data()
    sheet, nom, fields = body["sheet"], body["nom"], body["fields"]
    for month in data["monthly_data"]:
        if month["sheet"] == sheet:
            for group in ["pg","tj"]:
                for client in month[group]:
                    if client["nom"] == nom:
                        for k,v in fields.items():
                            client[k] = v
                        recompute_status(client)
    save_data(data)
    return jsonify({"ok": True})

@app.route("/api/toggle_check", methods=["POST"])
@login_required
def api_toggle_check():
    body = request.json
    data = load_data()
    sheet, nom, field = body["sheet"], body["nom"], body["field"]
    for month in data["monthly_data"]:
        if month["sheet"] == sheet:
            for group in ["pg","tj"]:
                for client in month[group]:
                    if client["nom"] == nom:
                        current = client.get(field, "")
                        client[field] = "X" if current != "X" else ""
    save_data(data)
    return jsonify({"ok": True})

@app.route("/api/create_month", methods=["POST"])
@login_required
def api_create_month():
    body = request.json
    data = load_data()
    from_sheet = body["from_sheet"]
    new_name = body.get("new_name", "").strip()
    if not new_name:
        # Auto-generate next month name
        name = from_sheet.strip().lower()
        found_m, found_y = 0, 2026
        for i, m in enumerate(MOIS_FR):
            if m.lower() in name: found_m = i; break
        for y in range(2024, 2030):
            if str(y) in name: found_y = y; break
        next_m = (found_m + 1) % 12
        next_y = found_y + (1 if found_m == 11 else 0)
        new_name = f"{MOIS_FR[next_m]} {next_y}"

    if any(m["sheet"] == new_name for m in data["monthly_data"]):
        return jsonify({"ok": False, "error": "Ce mois existe deja", "name": new_name})

    src = next((m for m in data["monthly_data"] if m["sheet"] == from_sheet), None)
    if not src:
        return jsonify({"ok": False, "error": "Mois source introuvable"})

    RESET = ["mail_envoye","reponse","traite","ac","ve","bq","sa","tva_check","remarques"]
    def reset(c):
        nc = dict(c)
        for f in RESET: nc[f] = ""
        nc["status"] = "todo"
        if not nc.get("type_tva","").strip():
            nc["status"] = "na"; nc["mail_envoye"] = "X"
        return nc

    new_month = {"sheet": new_name, "sort_key": "",
                 "pg": [reset(c) for c in src.get("pg",[])],
                 "tj": [reset(c) for c in src.get("tj",[])]}
    data["monthly_data"].append(new_month)
    save_data(data)
    return jsonify({"ok": True, "name": new_name})

@app.route("/api/update_client_master", methods=["POST"])
@login_required
def api_update_master():
    body = request.json
    data = load_data()
    old_nom, fields = body["old_nom"], body["fields"]

    for c in data.get("clients_master", []):
        if c["nom"] == old_nom:
            for k, v in fields.items(): c[k] = v
            break

    new_ec = fields.get("ec", "").upper()
    propagate = ["nom","num","clt","ec","email","type_tva","tva_taux","freq","commentaire"]
    for month in data["monthly_data"]:
        for group in ["pg","tj"]:
            for client in month.get(group, []):
                if client["nom"] == old_nom:
                    for k in propagate:
                        if k in fields: client[k] = fields[k]
                    recompute_status(client)
                    if new_ec and ((new_ec == "PG" and group == "tj") or (new_ec == "TJ" and group == "pg")):
                        month[group].remove(client)
                        month.setdefault("pg" if new_ec == "PG" else "tj", []).append(client)
                    break
    save_data(data)
    return jsonify({"ok": True})

@app.route("/api/add_client", methods=["POST"])
@login_required
def api_add_client():
    body = request.json
    data = load_data()
    new_client = body["client"]
    data.setdefault("clients_master", []).append(new_client)

    ec_group = "pg" if new_client.get("ec","PG").upper() == "PG" else "tj"
    for month in data["monthly_data"]:
        entry = dict(new_client)
        for f in ["mail_envoye","reponse","traite","remarques","ac","ve","bq","sa","tva_check"]:
            entry[f] = ""
        if not entry.get("type_tva","").strip():
            entry["status"] = "na"; entry["mail_envoye"] = "X"
        else:
            entry["status"] = "todo"
        month.setdefault(ec_group, []).append(entry)
    save_data(data)
    return jsonify({"ok": True})

@app.route("/api/delete_client", methods=["POST"])
@login_required
def api_delete_client():
    body = request.json
    data = load_data()
    nom = body["nom"]
    data["clients_master"] = [c for c in data.get("clients_master",[]) if c["nom"] != nom]
    for month in data["monthly_data"]:
        for group in ["pg","tj"]:
            month[group] = [c for c in month.get(group,[]) if c["nom"] != nom]
    save_data(data)
    return jsonify({"ok": True})

@app.route("/api/send_mail", methods=["POST"])
@login_required
def api_send_mail():
    body = request.json
    data = load_data()
    sheet, nom = body["sheet"], body["nom"]

    client = next((c for c in data.get("clients_master",[]) if c["nom"] == nom), None)
    if not client:
        return jsonify({"ok": False, "error": "Client introuvable"})
    if not client.get("email"):
        return jsonify({"ok": False, "error": "Pas d'email pour ce client."})
    if not client.get("mail_objet") or not client.get("mail_body"):
        return jsonify({"ok": False, "error": "Pas de modele de mail. Modifiez la fiche client."})

    mois_str, annee_str = sheet, ""
    yr = re.search(r"(20\d{2})", sheet)
    if yr: annee_str = yr.group(1)
    for m in MOIS_FR:
        if m.lower() in sheet.lower(): mois_str = m; break

    date_limite = "le " + str(client.get("tva_taux","")) if client.get("tva_taux") else ""
    replacements = {"{nom}": client["nom"], "{mois}": mois_str, "{annee}": annee_str, "{date_limite}": date_limite}
    subject = client["mail_objet"]
    mail_body = client["mail_body"]
    for k, v in replacements.items():
        subject = subject.replace(k, v)
        mail_body = mail_body.replace(k, v)

    now_str = datetime.now().strftime("%d/%m/%Y %H:%M")
    for month in data["monthly_data"]:
        if month["sheet"] == sheet:
            for group in ["pg","tj"]:
                for c in month[group]:
                    if c["nom"] == nom:
                        c["mail_envoye"] = now_str
                        recompute_status(c)
    save_data(data)
    return jsonify({"ok": True, "date": now_str, "to": client["email"], "subject": subject, "body": mail_body})

# ══════════════════════════════════════
#  RUN
# ══════════════════════════════════════

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    print(f"\n  TVA Manager Pro Online — http://localhost:{port}\n")
    app.run(host="0.0.0.0", port=port, debug=False)
