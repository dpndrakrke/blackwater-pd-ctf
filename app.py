# app.py
import os
from flask import Flask, render_template, request, redirect, make_response
import jwt
from datetime import datetime, timedelta

app = Flask(__name__)

# 🔑 CRITICAL VULNERABILITY: Weak, guessable JWT secret (based on department motto)
JWT_SECRET = "ServeAndProtect2025"

# Helper: get case list (reusable)
def get_cases():
    return [
        {"id": "112", "title": "Bicycle Theft - Downtown", "status": "Open"},
        {"id": "209", "title": "Vandalism - City Park", "status": "In Progress"},
        {"id": "305", "title": "Suspicious Activity - Oak Street", "status": "Awaiting Report"},
        {"id": "001", "title": "Operation Silent Shadow", "status": "SEALED"}
    ]

@app.route('/')
def index():
    return redirect('/login')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        badge_id = request.form['badge_id'].strip()
        if not badge_id or not badge_id.replace('_', '').replace('-', '').isalnum():
            return "Invalid badge ID. Use letters, numbers, underscores, or hyphens only.", 400

        # Issue JWT token (everyone starts as 'officer')
        token = jwt.encode({
            "user": badge_id,
            "role": "officer",
            "exp": datetime.utcnow() + timedelta(days=365)  # 1 year expiry
        }, JWT_SECRET, algorithm="HS256")

        resp = make_response(redirect('/dashboard'))
        # 🔑 CRITICAL FIX: path='/' ensures cookie is sent to ALL routes (including /admin/...)
        resp.set_cookie('token', token, httponly=False, samesite='Lax', path='/')
        return resp

    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    token = request.cookies.get('token')
    if not token:
        return redirect('/login')
    
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        user = payload['user']
        role = payload['role']
        cases = [c for c in get_cases() if c["id"] != "001"]
        return render_template('dashboard.html', user=user, role=role, cases=cases)
    except jwt.ExpiredSignatureError:
        return render_template('session_expired.html'), 401
    except Exception:
        return "Invalid session. Please log in again.", 403

@app.route('/evidence')
def evidence():
    token = request.cookies.get('token')
    if not token:
        return redirect('/login')
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        role = payload['role']
        cases = get_cases()
        return render_template('evidence.html', role=role, cases=cases)
    except jwt.ExpiredSignatureError:
        return render_template('session_expired.html'), 401
    except Exception:
        return redirect('/login')

@app.route('/admin/case/001')
def case_001():
    token = request.cookies.get('token')
    if not token:
        return redirect('/login')

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        if payload.get('role') == 'chief':
            return render_template('admin/case_001.html')
        else:
            return render_template('403.html', 
                                   required_role="chief", 
                                   current_role=payload.get('role', 'unknown')), 403
    except jwt.ExpiredSignatureError:
        return render_template('session_expired.html'), 401
    except Exception:
        return render_template('invalid_token.html'), 403

@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)