"""
VulnBank - Deliberately Vulnerable Web App for VAPT Practice
WARNING: This app is intentionally insecure. Run ONLY on localhost.
"""
from flask import (Flask, request, render_template, redirect,
                   session, jsonify, make_response, url_for)
from markupsafe import Markup
from jinja2 import Template
import sqlite3, os, subprocess, pickle, base64, json, hashlib, time
import xml.etree.ElementTree as ET
import jwt

app = Flask(__name__)
app.secret_key = 'secret'          # VULN-15: Weak secret key
app.config['DEBUG'] = True         # VULN-16: Debug mode on
app.config['MAX_CONTENT_LENGTH'] = None  # VULN-12: No upload size limit

# VULN-21: Hardcoded credentials
ADMIN_USER     = 'admin'
ADMIN_PASS     = 'admin123'
JWT_SECRET     = 'jwtsecret'
DB             = 'vulnbank.db'


# ── Database ──────────────────────────────────────────────────────
def get_db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,          -- stored in plaintext (VULN-13)
            email    TEXT,
            balance  REAL DEFAULT 1000.0,
            is_admin INTEGER DEFAULT 0,
            role     TEXT DEFAULT 'user',
            api_key  TEXT
        );
        CREATE TABLE IF NOT EXISTS products (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT,
            description TEXT,
            price       REAL
        );
        CREATE TABLE IF NOT EXISTS feedback (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id   INTEGER,
            content   TEXT,
            timestamp TEXT
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            from_user INTEGER,
            to_user   INTEGER,
            amount    REAL,
            timestamp TEXT
        );
        CREATE TABLE IF NOT EXISTS coupons (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            code     TEXT UNIQUE,
            discount REAL
        );
        CREATE TABLE IF NOT EXISTS notes (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            content TEXT,
            private INTEGER DEFAULT 1
        );
    """)
    # Seed data
    users = [
        ('admin',  'admin123',  'admin@vulnbank.com',  99999.0, 1, 'admin', 'sk-admin-001'),
        ('alice',  'alice123',  'alice@example.com',   5000.0,  0, 'user',  'sk-alice-002'),
        ('bob',    'password',  'bob@example.com',     2500.0,  0, 'user',  'sk-bob-003'),
        ('charlie','charlie1',  'charlie@example.com', 1000.0,  0, 'user',  'sk-charlie-004'),
    ]
    for u in users:
        try:
            cur.execute("INSERT INTO users (username,password,email,balance,is_admin,role,api_key) VALUES (?,?,?,?,?,?,?)", u)
        except: pass

    products = [('Laptop','High-end laptop',999.99),('Phone','Latest phone',699.99),('Tablet','10-inch tablet',399.99)]
    for p in products:
        try: cur.execute("INSERT INTO products (name,description,price) VALUES (?,?,?)", p)
        except: pass

    for code,disc in [('SAVE10',10.0),('HALFOFF',50.0),('FREE100',100.0)]:
        try: cur.execute("INSERT INTO coupons (code,discount) VALUES (?,?)", (code,disc))
        except: pass

    for uid,content,priv in [(1,'Admin secret note: prod DB password is Sup3rS3cr3t!',1),(2,'Alice private note: SSN 123-45-6789',1),(3,'Bob note: public info',0)]:
        try: cur.execute("INSERT INTO notes (user_id,content,private) VALUES (?,?,?)", (uid,content,priv))
        except: pass

    conn.commit(); conn.close()

    os.makedirs('uploads', exist_ok=True)
    os.makedirs('files',   exist_ok=True)
    with open('files/secret.txt','w') as f:
        f.write("DB_PASSWORD=Sup3rS3cr3t!\nAWS_KEY=AKIA1234567890\nJWT_SECRET=jwtsecret\n")
    with open('files/readme.txt','w') as f:
        f.write("VulnBank readme file.\n")


# ── Home ──────────────────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')


# ── VULN-01: SQL Injection in Login ──────────────────────────────
@app.route('/login', methods=['GET','POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username','')
        password = request.form.get('password','')
        conn = get_db()
        # VULNERABLE: direct string interpolation
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        try:
            user = conn.execute(query).fetchone()
        except Exception as e:
            # VULN-17: Verbose error with full query exposed
            return f"<pre style='background:#000;color:#f00;padding:20px'>DB Error: {e}<br>Query: {query}</pre>", 500
        conn.close()
        if user:
            session['user_id']  = user['id']
            session['username'] = user['username']
            session['is_admin'] = user['is_admin']
            resp = make_response(redirect('/dashboard'))
            # VULN-18: Admin flag in non-httponly cookie
            resp.set_cookie('is_admin', str(user['is_admin']), httponly=False)
            resp.set_cookie('username', user['username'],       httponly=False)
            return resp
        error = 'Invalid credentials'
    return render_template('login.html', error=error)


# ── VULN-02: No Input Validation on Register ─────────────────────
@app.route('/register', methods=['GET','POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form.get('username','')
        password = request.form.get('password','')  # stored as plaintext
        email    = request.form.get('email','')
        # No length/format/strength validation
        conn = get_db()
        try:
            conn.execute("INSERT INTO users (username,password,email) VALUES (?,?,?)", (username,password,email))
            conn.commit(); conn.close()
            return redirect('/login')
        except Exception as e:
            error = str(e)
        conn.close()
    return render_template('register.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect('/'))
    resp.delete_cookie('is_admin')
    resp.delete_cookie('username')
    return resp


# ── Dashboard ─────────────────────────────────────────────────────
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect('/login')
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    txs  = conn.execute(
        "SELECT * FROM transactions WHERE from_user=? OR to_user=? ORDER BY id DESC LIMIT 10",
        (session['user_id'], session['user_id'])
    ).fetchall()
    conn.close()
    return render_template('dashboard.html', user=user, transactions=txs)


# ── VULN-03: IDOR – Access Any User's Data ────────────────────────
@app.route('/users/<int:uid>')
def view_user(uid):
    if 'user_id' not in session:
        return redirect('/login')
    conn = get_db()
    # No ownership check – any user can read any user
    user  = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    notes = conn.execute("SELECT * FROM notes WHERE user_id=?", (uid,)).fetchall()  # including private!
    conn.close()
    if not user: return "User not found", 404
    return render_template('user_profile.html', user=user, notes=notes)


# ── VULN-04: Mass Assignment ──────────────────────────────────────
@app.route('/profile', methods=['GET','POST'])
def profile():
    if 'user_id' not in session:
        return redirect('/login')
    conn = get_db()
    if request.method == 'POST':
        data = request.get_json() or {}
        # Accepts any field including is_admin, balance, role
        for key, val in data.items():
            try:
                conn.execute(f"UPDATE users SET {key}=? WHERE id=?", (val, session['user_id']))
                conn.commit()
            except: pass
        conn.close()
        return jsonify({'status':'updated'})
    user = conn.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    conn.close()
    return render_template('profile.html', user=user)


# ── VULN-05: Stored XSS in Feedback ──────────────────────────────
@app.route('/feedback', methods=['GET','POST'])
def feedback():
    conn = get_db()
    if request.method == 'POST':
        if 'user_id' not in session:
            return redirect('/login')
        content = request.form.get('content','')
        # No sanitization – stored XSS
        conn.execute("INSERT INTO feedback (user_id,content,timestamp) VALUES (?,?,datetime('now'))",
                     (session['user_id'], content))
        conn.commit()
    items = conn.execute(
        "SELECT f.*,u.username FROM feedback f JOIN users u ON f.user_id=u.id ORDER BY f.id DESC"
    ).fetchall()
    conn.close()
    return render_template('feedback.html', feedbacks=items)


# ── VULN-06: Reflected XSS + SQL Injection in Search ─────────────
@app.route('/search')
def search():
    q = request.args.get('q','')
    conn = get_db()
    # SQL Injection
    sql = f"SELECT * FROM products WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'"
    try:    products = conn.execute(sql).fetchall()
    except: products = []
    conn.close()
    # Reflected XSS – query injected raw into template
    return render_template('search.html', products=products, query=Markup(q))


# ── VULN-07: Command Injection ────────────────────────────────────
@app.route('/ping', methods=['GET','POST'])
def ping():
    result = None
    if request.method == 'POST':
        host = request.form.get('host','')
        try:
            # shell=True + unsanitized input
            out = subprocess.check_output(
                f"ping -n 2 {host}", shell=True,
                stderr=subprocess.STDOUT, timeout=10
            )
            result = out.decode('utf-8', errors='ignore')
        except subprocess.TimeoutExpired:
            result = "Timeout"
        except Exception as e:
            result = str(e)
    return render_template('ping.html', result=result)


# ── VULN-08: Path Traversal / Local File Inclusion ────────────────
@app.route('/read')
def read_file():
    filename = request.args.get('file','readme.txt')
    try:
        # No path sanitisation – ../../etc/passwd etc.
        with open(os.path.join('files', filename), 'r', errors='ignore') as f:
            content = f.read()
    except Exception as e:
        content = str(e)
    return render_template('read_file.html', filename=filename, content=content)


# ── VULN-09: Insecure Deserialization (Pickle) ────────────────────
@app.route('/deserialize', methods=['GET','POST'])
def deserialize():
    result = None
    if request.method == 'POST':
        data = request.form.get('data','')
        try:
            obj = pickle.loads(base64.b64decode(data))
            result = str(obj)
        except Exception as e:
            result = f"Error: {e}"
    return render_template('deserialize.html', result=result)


# ── VULN-10: Server-Side Template Injection (SSTI) ────────────────
@app.route('/template', methods=['GET','POST'])
def ssti():
    output = None
    if request.method == 'POST':
        user_input = request.form.get('template','')
        try:
            # Direct Jinja2 Template render of user input
            output = Template(user_input).render()
        except Exception as e:
            output = str(e)
    return render_template('template_test.html', output=output)


# ── VULN-11: XXE – XML External Entity ───────────────────────────
@app.route('/import', methods=['GET','POST'])
def import_xml():
    result = None
    if request.method == 'POST':
        xml_data = request.form.get('xml','')
        try:
            # No defusedxml – external entities not blocked
            root = ET.fromstring(xml_data)
            items = [{c.tag: c.text} for c in root]
            result = json.dumps(items, indent=2)
        except Exception as e:
            result = f"Error: {e}"
    return render_template('import_xml.html', result=result)


# ── VULN-12: Unrestricted File Upload ────────────────────────────
@app.route('/upload', methods=['GET','POST'])
def upload():
    message = None
    if 'user_id' not in session:
        return redirect('/login')
    if request.method == 'POST':
        f = request.files.get('file')
        if f:
            # No type check, no size limit, filename not sanitised
            path = os.path.join('uploads', f.filename)
            f.save(path)
            message = f"Saved → {path}"
    files = os.listdir('uploads') if os.path.exists('uploads') else []
    return render_template('upload.html', message=message, files=files)


# ── VULN-13: Open Redirect ────────────────────────────────────────
@app.route('/redirect')
def open_redirect():
    url = request.args.get('next','/')
    return redirect(url)  # No validation


# ── VULN-14: Broken Access Control – Admin via Cookie ─────────────
@app.route('/admin')
def admin():
    # Only checks a client-side cookie – trivially bypassed
    if request.cookies.get('is_admin') != '1':
        return render_template('error.html', msg="Access Denied – set cookie is_admin=1"), 403
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()  # returns plaintext passwords
    conn.close()
    return render_template('admin.html', users=users)


# ── VULN-15: Sensitive Data Exposure via Unauthenticated API ──────
@app.route('/api/users')
def api_users():
    # No auth required – returns passwords, api_keys, balances
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])


# ── VULN-16: JWT None-Algorithm Bypass ───────────────────────────
@app.route('/api/token', methods=['POST'])
def get_token():
    data = request.get_json() or {}
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username=? AND password=?",
                        (data.get('username',''), data.get('password',''))).fetchone()
    conn.close()
    if user:
        token = jwt.encode({'user_id':user['id'],'username':user['username'],'is_admin':user['is_admin']},
                           JWT_SECRET, algorithm='HS256')
        return jsonify({'token': token})
    return jsonify({'error':'Invalid credentials'}), 401

@app.route('/api/profile')
def api_profile():
    token = request.headers.get('Authorization','').replace('Bearer ','')
    try:
        # VULN: accepts 'none' algorithm – attacker can forge tokens
        parts = token.split('.')
        if len(parts) == 3:
            header  = json.loads(base64.b64decode(parts[0] + '==').decode())
            payload = json.loads(base64.b64decode(parts[1] + '==').decode())
            if header.get('alg','').lower() == 'none':
                # Skip signature verification!
                return jsonify({'vuln':'JWT none-alg bypass', 'data': payload})
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return jsonify(payload)
    except Exception as e:
        return jsonify({'error': str(e)}), 401


# ── VULN-17: Business Logic – Negative Transfer ───────────────────
@app.route('/transfer', methods=['GET','POST'])
def transfer():
    if 'user_id' not in session:
        return redirect('/login')
    conn   = get_db()
    users  = conn.execute("SELECT id,username FROM users WHERE id!=?", (session['user_id'],)).fetchall()
    msg    = None
    if request.method == 'POST':
        to_id  = request.form.get('to_user')
        try:    amount = float(request.form.get('amount', 0))
        except: amount = 0
        # No negative check, no balance check, no self-transfer check
        conn.execute("UPDATE users SET balance=balance-? WHERE id=?", (amount, session['user_id']))
        conn.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, to_id))
        conn.execute("INSERT INTO transactions (from_user,to_user,amount,timestamp) VALUES (?,?,?,datetime('now'))",
                     (session['user_id'], to_id, amount))
        conn.commit()
        msg = f"Transferred ${amount:.2f}"
    conn.close()
    return render_template('transfer.html', users=users, msg=msg)


# ── VULN-18: Business Logic – Coupon Reuse / Race Condition ───────
@app.route('/coupon', methods=['GET','POST'])
def coupon():
    if 'user_id' not in session:
        return redirect('/login')
    conn   = get_db()
    result = None
    if request.method == 'POST':
        code   = request.form.get('code','')
        amount = float(request.form.get('amount', 100) or 100)
        c = conn.execute("SELECT * FROM coupons WHERE code=?", (code,)).fetchone()
        if c:
            discount = (c['discount'] / 100.0) * amount
            # No per-user tracking, no single-use enforcement
            conn.execute("UPDATE users SET balance=balance+? WHERE id=?", (discount, session['user_id']))
            conn.commit()
            result = f"Applied! +${discount:.2f} added to your balance."
        else:
            result = "Invalid coupon."
    conn.close()
    return render_template('coupon.html', result=result)


# ── VULN-19: Predictable Password Reset Token ─────────────────────
@app.route('/reset', methods=['GET','POST'])
def reset():
    msg = None
    if request.method == 'POST':
        username = request.form.get('username','')
        # Token is just base64(username) – trivially forgeable
        token = base64.b64encode(username.encode()).decode()
        msg   = f"Reset link (shown for demo): /reset/confirm?token={token}&user={username}"
    return render_template('reset.html', msg=msg)

@app.route('/reset/confirm', methods=['GET','POST'])
def reset_confirm():
    token    = request.args.get('token','')
    username = request.args.get('user','')
    expected = base64.b64encode(username.encode()).decode()
    if token != expected:
        return "Invalid token", 403
    msg = None
    if request.method == 'POST':
        new_pass = request.form.get('password','')
        conn = get_db()
        conn.execute("UPDATE users SET password=? WHERE username=?", (new_pass, username))
        conn.commit(); conn.close()
        return redirect('/login')
    return render_template('reset_confirm.html', username=username, token=token, msg=msg)


# ── VULN-20: Information Disclosure – Debug Endpoint ─────────────
@app.route('/debug')
def debug_info():
    # Unauthenticated – leaks secrets, paths, env vars
    return jsonify({
        'secret_key': app.secret_key,
        'jwt_secret': JWT_SECRET,
        'db_path':    DB,
        'cwd':        os.getcwd(),
        'env':        dict(os.environ),
    })


# ── VULN-21: IDOR on Private Notes ───────────────────────────────
@app.route('/notes')
def notes():
    if 'user_id' not in session:
        return redirect('/login')
    note_id = request.args.get('id')
    conn    = get_db()
    if note_id:
        # Returns note regardless of owner or private flag
        note = conn.execute("SELECT n.*,u.username FROM notes n JOIN users u ON n.user_id=u.id WHERE n.id=?",
                            (note_id,)).fetchone()
        conn.close()
        return render_template('note.html', note=note)
    my_notes = conn.execute("SELECT * FROM notes WHERE user_id=?", (session['user_id'],)).fetchall()
    conn.close()
    return render_template('notes.html', notes=my_notes)


if __name__ == '__main__':
    init_db()
    print("\n" + "="*60)
    print("  VulnBank – Deliberately Vulnerable App")
    print("  Running at: http://127.0.0.1:5000")
    print("  Logins: admin/admin123  alice/alice123  bob/password")
    print("="*60 + "\n")
    app.run(debug=True, host='127.0.0.1', port=5000)
