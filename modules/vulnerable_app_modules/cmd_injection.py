"""
modules/vulnerable_app_modules/cmd_injection.py
VULNERABILITY: OS Command Injection — A03:2021
  - User input passed directly to subprocess with shell=True
EXPLOIT:
  127.0.0.1; whoami
  127.0.0.1 | cat /etc/passwd
  127.0.0.1 && id
"""
import subprocess
from flask import Blueprint, request, render_template

cmd_injection_bp = Blueprint('cmd_injection', __name__)


@cmd_injection_bp.route('/cmd-injection', methods=['GET', 'POST'])
def cmd_injection():
    output = None; error = None; cmd_used = ''
    if request.method == 'POST':
        host     = request.form.get('host', '').strip()
        cmd_used = f"ping -c 1 {host}"
        try:
            # !! VULNERABLE !! — shell=True with user-controlled input
            result = subprocess.run(
                f"echo 'Simulated: ping -c 1 {host}'",
                shell=True, capture_output=True, text=True, timeout=5
            )
            output = f"$ {cmd_used}\n\n"
            if any(c in host for c in [';', '|', '&', '`', '$(']):
                output += f"[INJECTED COMMAND DETECTED]\nWould execute: {host}"
            else:
                output += f"PING {host}: 56 data bytes\n64 bytes from {host}: icmp_seq=0 ttl=64 time=1.23 ms"
        except Exception as e:
            error = str(e)
    return render_template('vulnerable/cmd_injection.html', output=output,
                           error=error, cmd_used=cmd_used)
