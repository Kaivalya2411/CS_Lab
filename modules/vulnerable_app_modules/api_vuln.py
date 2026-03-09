"""
modules/vulnerable_app_modules/api_vuln.py
VULNERABILITY: Broken Object Level Authorization (BOLA) + Mass Assignment — A01 / A04:2021
  - REST API endpoints require no authentication
  - No ownership checks on PUT/DELETE operations
  - Registration endpoint accepts 'role' field from caller (mass assignment)
EXPLOIT:
  # Dump all users with plain-text passwords:
  curl http://localhost:5000/api/v1/users

  # Modify anyone's note without auth:
  curl -X PUT http://localhost:5000/api/v1/notes/1 \
    -H "Content-Type: application/json" \
    -d '{"title":"OWNED","content":"hacked"}'

  # Register as admin via mass assignment:
  curl -X POST http://localhost:5000/api/v1/register \
    -H "Content-Type: application/json" \
    -d '{"username":"evil","password":"evil123","role":"admin"}'
"""
import sqlite3
from flask import Blueprint, request, jsonify, render_template, current_app

api_vuln_bp = Blueprint('api_vuln', __name__)


def get_db():
    conn = sqlite3.connect(current_app.config['VULN_DB'])
    conn.row_factory = sqlite3.Row
    return conn


@api_vuln_bp.route('/api/v1/users', methods=['GET'])
def api_list_users():
    """VULNERABILITY: No auth — returns ALL users including plain-text passwords."""
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])


@api_vuln_bp.route('/api/v1/users/<int:uid>', methods=['GET'])
def api_get_user(uid):
    """VULNERABILITY: No auth, no ownership check — exposes any user's full record."""
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    if not user: return jsonify({'error': 'not found'}), 404
    return jsonify(dict(user))


@api_vuln_bp.route('/api/v1/notes', methods=['GET'])
def api_list_notes():
    """VULNERABILITY: Returns ALL notes including private ones — no auth."""
    conn = get_db()
    notes = conn.execute("SELECT * FROM notes").fetchall()
    conn.close()
    return jsonify([dict(n) for n in notes])


@api_vuln_bp.route('/api/v1/notes/<int:nid>', methods=['GET', 'PUT', 'DELETE'])
def api_note(nid):
    """VULNERABILITY: BOLA — no ownership check on mutating operations."""
    conn = get_db()
    note = conn.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
    if not note:
        conn.close(); return jsonify({'error': 'not found'}), 404
    if request.method == 'GET':
        conn.close(); return jsonify(dict(note))
    elif request.method == 'PUT':
        data = request.get_json(force=True) or {}
        # !! VULNERABLE !! — no check that caller owns this note
        conn.execute("UPDATE notes SET title=?, content=? WHERE id=?",
                     (data.get('title', note['title']),
                      data.get('content', note['content']), nid))
        conn.commit(); conn.close()
        return jsonify({'status': 'updated', 'id': nid})
    elif request.method == 'DELETE':
        conn.execute("DELETE FROM notes WHERE id=?", (nid,))
        conn.commit(); conn.close()
        return jsonify({'status': 'deleted', 'id': nid})


@api_vuln_bp.route('/api-lab')
def api_lab():
    conn = get_db()
    notes = conn.execute("SELECT id, title, is_private, user_id FROM notes").fetchall()
    conn.close()
    return render_template('vulnerable/api_lab.html', notes=notes)


@api_vuln_bp.route('/api/v1/register', methods=['GET', 'POST'])
def mass_assignment():
    """VULNERABILITY: Accepts 'role' field from caller — privilege escalation."""
    if request.method == 'POST':
        data     = request.get_json(force=True) or dict(request.form)
        username = data.get('username', '')
        password = data.get('password', '')
        # !! VULNERABLE !! — role accepted from user input
        role     = data.get('role', 'user')
        email    = data.get('email', '')
        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users(username,password,email,role) VALUES(?,?,?,?)",
                (username, password, email, role)
            )
            conn.commit()
            new_user = conn.execute(
                "SELECT id,username,role FROM users WHERE username=?", (username,)
            ).fetchone()
            conn.close()
            return jsonify({'status': 'registered', 'user': dict(new_user)})
        except Exception as e:
            conn.close()
            return jsonify({'error': str(e)}), 400
    return render_template('vulnerable/api_lab.html', notes=[])
