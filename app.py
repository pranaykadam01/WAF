from flask import Flask, request, render_template, redirect, url_for, session, jsonify
import sqlite3, os, subprocess

app = Flask(__name__)
app.secret_key = "supersecretkey123"
UPLOAD_FOLDER = "/tmp/uploads"
DB_PATH = "/tmp/jobonstreet.db"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ── Database setup ────────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, role TEXT DEFAULT 'user')""")
    c.execute("""CREATE TABLE IF NOT EXISTS jobs (
        id INTEGER PRIMARY KEY, title TEXT, company TEXT, location TEXT, salary TEXT, description TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS applications (
        id INTEGER PRIMARY KEY, user_id INTEGER, job_id INTEGER, resume TEXT, status TEXT DEFAULT 'pending')""")
    c.execute("""CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY, job_id INTEGER, username TEXT, comment TEXT)""")
    # Seed data
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        c.execute("INSERT INTO users VALUES (1,'admin','admin123','admin@jobonstreet.in','admin')")
        c.execute("INSERT INTO users VALUES (2,'john','password123','john@email.com','user')")
        c.execute("INSERT INTO users VALUES (3,'jane','jane456','jane@email.com','user')")
    c.execute("SELECT COUNT(*) FROM jobs")
    if c.fetchone()[0] == 0:
        jobs = [
            (1,'Senior Python Developer','TechCorp','Mumbai','₹18-25 LPA','5+ years Python, Django, REST APIs required.'),
            (2,'Cybersecurity Analyst','SecureIT','Bangalore','₹12-18 LPA','CEH/CISSP preferred. Hands-on with SIEM tools.'),
            (3,'Full Stack Developer','StartupXYZ','Remote','₹10-15 LPA','React, Node.js, MongoDB. Flexible hours.'),
            (4,'Network Engineer','NetSolutions','Delhi','₹8-12 LPA','CCNA/CCNP, Firewall management experience.'),
            (5,'DevOps Engineer','CloudBase','Pune','₹15-22 LPA','AWS, Docker, Kubernetes, CI/CD pipelines.'),
        ]
        c.executemany("INSERT INTO jobs VALUES (?,?,?,?,?,?)", jobs)
    conn.commit()
    conn.close()

init_db()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# ── HOME ──────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    conn = get_db()
    jobs = conn.execute("SELECT * FROM jobs LIMIT 3").fetchall()
    conn.close()
    return render_template('index.html', jobs=jobs, user=session.get('user'))

# ── LOGIN (SQL Injection vulnerable) ─────────────────────────────────────────
@app.route('/login', methods=['GET','POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        # VULNERABLE: direct string interpolation — SQL injection possible
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        user = conn.execute(query).fetchone()
        conn.close()
        if user:
            session['user'] = dict(user)
            return redirect(url_for('dashboard'))
        else:
            error = "Invalid username or password"
    return render_template('login.html', error=error)

# ── REGISTER ──────────────────────────────────────────────────────────────────
@app.route('/register', methods=['GET','POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        email    = request.form['email']
        conn = get_db()
        try:
            conn.execute(f"INSERT INTO users (username,password,email) VALUES ('{username}','{password}','{email}')")
            conn.commit()
            conn.close()
            return redirect(url_for('login'))
        except:
            error = "Username already exists"
            conn.close()
    return render_template('register.html', error=error)

# ── DASHBOARD ─────────────────────────────────────────────────────────────────
@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    conn = get_db()
    jobs = conn.execute("SELECT * FROM jobs").fetchall()
    conn.close()
    return render_template('dashboard.html', jobs=jobs, user=session['user'])

# ── JOBS SEARCH (SQL Injection + XSS vulnerable) ──────────────────────────────
@app.route('/jobs')
def jobs():
    search = request.args.get('q', '')
    conn = get_db()
    # VULNERABLE: SQL injection in search
    query = f"SELECT * FROM jobs WHERE title LIKE '%{search}%' OR company LIKE '%{search}%' OR location LIKE '%{search}%'"
    results = conn.execute(query).fetchall()
    conn.close()
    # VULNERABLE: XSS — search term reflected without escaping in template
    return render_template('jobs.html', jobs=results, search=search, user=session.get('user'))

# ── JOB DETAIL + COMMENTS (XSS vulnerable) ───────────────────────────────────
@app.route('/job/<int:job_id>', methods=['GET','POST'])
def job_detail(job_id):
    conn = get_db()
    job = conn.execute(f"SELECT * FROM jobs WHERE id={job_id}").fetchone()
    if request.method == 'POST':
        comment  = request.form['comment']
        username = session.get('user', {}).get('username', 'Anonymous')
        # VULNERABLE: XSS — comment stored without sanitization
        conn.execute(f"INSERT INTO comments (job_id,username,comment) VALUES ({job_id},'{username}','{comment}')")
        conn.commit()
    comments = conn.execute(f"SELECT * FROM comments WHERE job_id={job_id}").fetchall()
    conn.close()
    return render_template('job_detail.html', job=job, comments=comments, user=session.get('user'))

# ── APPLY (File Upload vulnerable) ───────────────────────────────────────────
@app.route('/apply/<int:job_id>', methods=['GET','POST'])
def apply(job_id):
    if 'user' not in session:
        return redirect(url_for('login'))
    conn = get_db()
    job = conn.execute(f"SELECT * FROM jobs WHERE id={job_id}").fetchone()
    message = None
    if request.method == 'POST':
        file = request.files.get('resume')
        if file:
            # VULNERABLE: no file type validation — allows .php, .sh, .exe etc
            filename = file.filename
            filepath = os.path.join(UPLOAD_FOLDER, filename)
            file.save(filepath)
            conn.execute(f"INSERT INTO applications (user_id,job_id,resume) VALUES ({session['user']['id']},{job_id},'{filename}')")
            conn.commit()
            message = f"Application submitted! Resume '{filename}' uploaded successfully."
    conn.close()
    return render_template('apply.html', job=job, user=session['user'], message=message)

# ── PROFILE (IDOR vulnerable) ─────────────────────────────────────────────────
@app.route('/profile/<int:user_id>')
def profile(user_id):
    # VULNERABLE: IDOR — no check if logged-in user owns this profile
    conn = get_db()
    user = conn.execute(f"SELECT * FROM users WHERE id={user_id}").fetchone()
    apps = conn.execute(f"SELECT a.*,j.title FROM applications a JOIN jobs j ON a.job_id=j.id WHERE a.user_id={user_id}").fetchall()
    conn.close()
    return render_template('profile.html', profile_user=user, applications=apps, user=session.get('user'))

# ── PING TOOL (Command Injection vulnerable) ──────────────────────────────────
@app.route('/tools/ping', methods=['GET','POST'])
def ping_tool():
    result = None
    if request.method == 'POST':
        host = request.form['host']
        # VULNERABLE: command injection
        result = subprocess.getoutput(f"ping -c 2 {host}")
    return render_template('ping.html', result=result, user=session.get('user'))

# ── ADMIN PANEL (Broken Access Control) ───────────────────────────────────────
@app.route('/admin')
def admin():
    # VULNERABLE: only checks cookie, no server-side role verification
    if request.args.get('admin') == 'true' or (session.get('user') and session['user'].get('role') == 'admin'):
        conn = get_db()
        users = conn.execute("SELECT * FROM users").fetchall()
        apps  = conn.execute("SELECT a.*,u.username,j.title FROM applications a JOIN users u ON a.user_id=u.id JOIN jobs j ON a.job_id=j.id").fetchall()
        conn.close()
        return render_template('admin.html', users=users, applications=apps, user=session.get('user'))
    return render_template('admin.html', denied=True, user=session.get('user'))

# ── API (Sensitive data exposure) ─────────────────────────────────────────────
@app.route('/api/users')
def api_users():
    # VULNERABLE: exposes all users including passwords without authentication
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])

@app.route('/api/jobs')
def api_jobs():
    conn = get_db()
    jobs = conn.execute("SELECT * FROM jobs").fetchall()
    conn.close()
    return jsonify([dict(j) for j in jobs])

# ── LOGOUT ────────────────────────────────────────────────────────────────────
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=True)
