"""
modules/vulnerable_app_modules/xss.py
VULNERABILITY: Cross-Site Scripting (XSS) — A03:2021
  - Stored XSS: comments saved and rendered with | safe (no escaping)
  - Reflected XSS: msg param reflected directly into page
EXPLOIT:
  Stored:    <script>alert(document.cookie)</script>
  Reflected: /comment?msg=<img src=x onerror=alert(1)>
"""
from flask import Blueprint, request, render_template

xss_bp = Blueprint('xss', __name__)

# In-memory comment store (simulates DB persistence within session)
_comments = []


@xss_bp.route('/comment', methods=['GET', 'POST'])
def comment():
    """
    VULNERABILITY:
      - POST body stored without html.escape()
      - Template renders with {{ c.text | safe }} — disables Jinja2 auto-escaping
      - GET ?msg= parameter reflected with | safe
    """
    reflected = None
    msg = request.args.get('msg')
    if msg:
        # !! VULNERABLE !! — reflected straight into template with | safe
        reflected = msg

    if request.method == 'POST':
        author = request.form.get('author', 'anonymous')
        text   = request.form.get('text', '')[:500]
        # !! VULNERABLE !! — no html.escape(), no sanitisation
        _comments.append({'author': author, 'text': text})

    return render_template('vulnerable/comment.html', comments=_comments, reflected=reflected)
