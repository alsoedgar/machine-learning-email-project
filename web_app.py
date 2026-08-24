import os
import sys
import json
import csv
import subprocess
import secrets
import socket
from urllib.parse import urlsplit

def _ensure_virtualenv():
    # Skip check if compiled as a standalone PyInstaller binary
    if getattr(sys, 'frozen', False):
        return
        
    # Get project root folder containing this file
    base_dir = os.path.dirname(os.path.abspath(__file__))
    venv_dir = os.path.join(base_dir, '.venv')
    
    if not os.path.isdir(venv_dir):
        return
        
    # Verify if active interpreter path resides inside the .venv directory
    is_in_venv = venv_dir.lower() in sys.executable.lower()
    
    if not is_in_venv:
        # Resolve path to the local virtualenv python binary
        if os.name == 'nt':  # Windows
            venv_python = os.path.join(venv_dir, 'Scripts', 'python.exe')
        else:  # macOS / Linux
            venv_python = os.path.join(venv_dir, 'bin', 'python')
            
        if os.path.exists(venv_python):
            print(f"[*] Local virtual environment detected at {venv_python}")
            print("[*] Re-executing web_app.py using venv python interpreter...")
            sys.exit(subprocess.call([venv_python] + sys.argv))

_ensure_virtualenv()

from flask import Flask, request, render_template, jsonify
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.serving import make_server

# Corrected module import from 'EmailAnalyzersrc' to 'EmailAnalyzer'
from analyzer import EmailAnalyzer

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and for PyInstaller """
    try:
        # PyInstaller creates a temp folder and stores path in _MEIPASS
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_path, relative_path)

template_dir = resource_path('templates')
static_dir = resource_path('static')

app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY') or secrets.token_urlsafe(32)
app.config['MAX_CONTENT_LENGTH'] = 12 * 1024 * 1024
TRUSTED_LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1'}

# Initialize Flask-WTF CSRF protection
csrf = CSRFProtect(app)

# Initialize Flask-Limiter for rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["2000 per day", "500 per hour"],
    storage_uri="memory://"
)

# EmailAnalyzer selects a writable source, Docker, or packaged-app data path.
analyzer = EmailAnalyzer()

# Add strict security headers to all Flask responses
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self' data:; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'none'; "
        "frame-ancestors 'none';"
    )
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.before_request
def enforce_local_api_requests():
    """Keep every route local and reject cross-site/non-JSON mutations."""
    try:
        request_hostname = urlsplit(request.host_url).hostname
    except (TypeError, ValueError):
        request_hostname = None
    request_hostname = (request_hostname or '').lower().rstrip('.')
    if request_hostname not in TRUSTED_LOCAL_HOSTS:
        return jsonify({'error': 'This dashboard only accepts local hostnames'}), 400

    if not request.path.startswith('/api/') or request.method in {'GET', 'HEAD', 'OPTIONS'}:
        return None

    fetch_site = request.headers.get('Sec-Fetch-Site', '').lower()
    if fetch_site and fetch_site not in {'same-origin', 'same-site', 'none'}:
        return jsonify({'error': 'Cross-site API requests are not allowed'}), 403

    origin = request.headers.get('Origin')
    if origin:
        parsed_origin = urlsplit(origin)
        if (
            parsed_origin.scheme.lower() != request.scheme.lower()
            or parsed_origin.netloc.lower() != request.host.lower()
        ):
            return jsonify({'error': 'Request origin does not match this dashboard'}), 403

    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415
    return None


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({'error': 'Request body exceeds the 12 MB limit'}), 413


def json_object():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError('Request body must be a JSON object')
    return data


def create_app_server(bind_host, is_docker=False):
    """Bind the WSGI server before any browser is opened.

    Native runs prefer port 5000, but safely use an OS-selected loopback port
    when it is occupied. Docker keeps its fixed container port contract.
    """
    selected_port = 5000
    if not is_docker:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((bind_host, selected_port))
        except OSError:
            selected_port = 0
        finally:
            probe.close()
    server = make_server(bind_host, selected_port, app, threaded=False)
    actual_port = int(getattr(server, 'server_port', getattr(server, 'port', selected_port)))
    return server, actual_port

# ---------------------------------------------------------------------------
# View Routes
# ---------------------------------------------------------------------------

@app.route('/')
@app.route('/index.html')
def index():
    """Renders the dashboard.html template securely from the templates directory"""
    return render_template('dashboard.html')

# ---------------------------------------------------------------------------
# API routes use the JSON and same-origin checks in ``before_request``. Flask-
# WTF's form-token validation is exempted because this UI has no HTML forms.
# ---------------------------------------------------------------------------

@app.route('/api/analyze', methods=['POST'])
@limiter.limit("20 per minute")
@csrf.exempt
def api_analyze():
    try:
        data = json_object()
        email_content = data.get('email_content', '')
        if not isinstance(email_content, str) or not email_content.strip():
            return jsonify({'error': 'email_content must be a non-empty string'}), 400
        
        # Validate input size (prevent DoS)
        if len(email_content.encode('utf-8')) > 10 * 1024 * 1024:
            return jsonify({'error': 'Input size exceeds limit'}), 400
            
        # Sanitize input
        email_content = email_content.replace('\x00', '')
        email_content = ''.join(c for c in email_content if c.isprintable() or c in '\n\t\r')
        
        result = analyzer.analyze_email(email_content)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/history', methods=['GET'])
def api_history():
    logs = []
    if os.path.exists(analyzer.feedback_csv_path):
        try:
            with open(analyzer.feedback_csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    links_raw = row.get('defanged_links', '[]')
                    atts_raw = row.get('attachments', '[]')
                    try:
                        defanged_links = json.loads(links_raw)
                    except Exception:
                        defanged_links = []
                    try:
                        attachments = json.loads(atts_raw)
                    except Exception:
                        attachments = []

                    logs.append({
                        'timestamp': row.get('timestamp', ''),
                        'subject': row.get('subject', ''),
                        'from': row.get('from', ''),
                        'body_text': row.get('body_text', '').replace(' [NEWLINE] ', '\n'),
                        'assessment_prediction': row.get(
                            'assessment_prediction', row.get('model_prediction', '')
                        ),
                        'human_verdict': row.get('human_verdict', ''),
                        'defanged_links': defanged_links,
                        'attachments': attachments
                    })
        except Exception:
            pass
    
    logs.reverse()
    return jsonify(logs[:30])

@app.route('/api/clear_history', methods=['POST'])
@limiter.limit("5 per minute")
@csrf.exempt
def api_clear_history():
    try:
        json_object()
        current_model_dir = analyzer.model_dir
        if os.path.exists(analyzer.feedback_csv_path):
            os.remove(analyzer.feedback_csv_path)
        if os.path.exists(analyzer.model_path):
            os.remove(analyzer.model_path)
        analyzer.__init__(model_dir=current_model_dir)
        return jsonify({'status': 'success'})
    except Exception:
        app.logger.exception('Failed to clear history')
        return jsonify({'error': 'Could not clear history and reset the model'}), 500

@app.route('/api/delete_log', methods=['POST'])
@csrf.exempt
def api_delete_log():
    try:
        data = json_object()
        timestamp_to_delete = data.get('timestamp', '')
        if not isinstance(timestamp_to_delete, str) or not timestamp_to_delete or len(timestamp_to_delete) > 100:
            return jsonify({'error': 'A valid timestamp is required'}), 400
        rows_to_keep = []
        headers = []
        if os.path.exists(analyzer.feedback_csv_path):
            with open(analyzer.feedback_csv_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)
                headers = next(reader, [])
                for row in reader:
                    if row and row[0] != timestamp_to_delete:
                        rows_to_keep.append(row)
                        
            with open(analyzer.feedback_csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                if headers:
                    writer.writerow(headers)
                writer.writerows(rows_to_keep)
        
        return jsonify({'status': 'success'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/feedback', methods=['POST'])
@csrf.exempt
def api_feedback():
    try:
        data = json_object()
        metadata = data.get('metadata', {})
        prediction = data.get('prediction', '')
        confidence = data.get('confidence', 0.0)
        verdict = data.get('verdict', '')
        valid_labels = {'Safe', 'Spam', 'Malicious'}
        if not isinstance(metadata, dict):
            return jsonify({'error': 'metadata must be an object'}), 400
        if prediction not in valid_labels:
            return jsonify({'error': 'Invalid prediction label'}), 400
        if verdict not in valid_labels:
            return jsonify({'error': 'Invalid verdict label'}), 400
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            return jsonify({'error': 'confidence must be numeric'}), 400
        if not 0.0 <= confidence <= 1.0:
            return jsonify({'error': 'confidence must be between 0 and 1'}), 400
        for field in ('subject', 'from', 'body_text'):
            if not isinstance(metadata.get(field, ''), str):
                return jsonify({'error': f'metadata.{field} must be a string'}), 400
        if not isinstance(metadata.get('defanged_links', []), list):
            return jsonify({'error': 'metadata.defanged_links must be an array'}), 400
        if not isinstance(metadata.get('attachments', []), list):
            return jsonify({'error': 'metadata.attachments must be an array'}), 400
        if len(metadata.get('defanged_links', [])) > 100 or len(metadata.get('attachments', [])) > 100:
            return jsonify({'error': 'Feedback contains too many indicators'}), 400
        if len(metadata.get('subject', '').encode('utf-8')) > 10_000:
            return jsonify({'error': 'Feedback subject is too large'}), 400
        if len(metadata.get('from', '').encode('utf-8')) > 10_000:
            return jsonify({'error': 'Feedback sender is too large'}), 400
        if len(metadata.get('body_text', '').encode('utf-8')) > 1_000_000:
            return jsonify({'error': 'Feedback body is too large'}), 400
        
        logged = False
        retrained = False
        
        if verdict != prediction:
            logged = analyzer.log_feedback(metadata, prediction, confidence, verdict)
            if not logged:
                return jsonify({'error': 'Feedback could not be saved'}), 500
            retrained = analyzer.retrain_model()
        
        return jsonify({
            'status': 'success',
            'logged': logged,
            'retrained': retrained
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/retrain', methods=['POST'])
@limiter.limit("2 per minute")
@csrf.exempt
def api_retrain():
    try:
        json_object()
        retrained = analyzer.retrain_model()
        return jsonify({'status': 'success', 'retrained': bool(retrained)})
    except Exception:
        app.logger.exception('Model retraining failed')
        return jsonify({'error': 'Model retraining failed'}), 500

@app.route('/api/whitelist', methods=['GET'])
def api_whitelist():
    return jsonify(list(analyzer.whitelisted_domains))

@app.route('/api/whitelist/add', methods=['POST'])
@csrf.exempt
def api_whitelist_add():
    try:
        data = json_object()
        domain = data.get('domain', '')
        if not isinstance(domain, str):
            return jsonify({'error': 'domain must be a string'}), 400
        success = analyzer.add_to_whitelist(domain)
        normalized = analyzer._normalize_domain(domain)
        return jsonify({
            'status': 'success' if success else 'failed',
            'domain': normalized,
            'error': None if success else 'Enter a valid domain such as example.com',
        }), 200 if success else 400
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/whitelist/delete', methods=['POST'])
@csrf.exempt
def api_whitelist_delete():
    try:
        data = json_object()
        domain = data.get('domain', '')
        if not isinstance(domain, str):
            return jsonify({'error': 'domain must be a string'}), 400
        success = analyzer.remove_from_whitelist(domain)
        return jsonify({'status': 'success' if success else 'failed'}), 200 if success else 404
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/screenshot', methods=['POST'])
@csrf.exempt
def api_screenshot():
    try:
        data = json_object()
        url = data.get('url', '')
        if not isinstance(url, str) or not url or len(url) > 4_096:
            return jsonify({'error': 'A valid URL is required'}), 400
        result = analyzer.take_screenshot(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/analyze-link', methods=['POST'])
@csrf.exempt
def api_analyze_link():
    try:
        data = json_object()
        url = data.get('url', '')
        if not isinstance(url, str) or not url or len(url) > 4_096:
            return jsonify({'error': 'URL parameter is missing'}), 400
        result = analyzer.trace_link_redirects(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400


# ---------------------------------------------------------------------------
# Playwright Sandbox Action Routes
# ---------------------------------------------------------------------------

@app.route('/api/sandbox/start', methods=['POST'])
@limiter.limit("5 per minute")
@csrf.exempt
def api_sandbox_start():
    try:
        data = json_object()
        url = data.get('url', '')
        if not isinstance(url, str) or not url or len(url) > 4_096:
            return jsonify({'error': 'A valid URL is required'}), 400
        result = analyzer.start_sandbox(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/sandbox/click', methods=['POST'])
@csrf.exempt
def api_sandbox_click():
    try:
        data = json_object()
        x_pct = float(data.get('x_pct', 0))
        y_pct = float(data.get('y_pct', 0))
        if not (0.0 <= x_pct <= 1.0 and 0.0 <= y_pct <= 1.0):
            return jsonify({'error': 'Click coordinates must be between 0 and 1'}), 400
        result = analyzer.click_sandbox(x_pct, y_pct)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/sandbox/type', methods=['POST'])
@csrf.exempt
def api_sandbox_type():
    try:
        data = json_object()
        text = data.get('text', '')
        if not isinstance(text, str) or len(text) > 10_000:
            return jsonify({'error': 'Sandbox text must be a string under 10,000 characters'}), 400
        result = analyzer.type_sandbox(text)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/sandbox/key', methods=['POST'])
@csrf.exempt
def api_sandbox_key():
    try:
        data = json_object()
        key = data.get('key', '')
        allowed_keys = {
            'Enter', 'Backspace', 'Tab', 'Escape',
            'Alt+ArrowLeft', 'Alt+ArrowRight'
        }
        if key not in allowed_keys:
            return jsonify({'error': 'Unsupported sandbox key'}), 400
        result = analyzer.key_sandbox(key)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/sandbox/navigate', methods=['POST'])
@csrf.exempt
def api_sandbox_navigate():
    try:
        data = json_object()
        url = data.get('url', '')
        if not isinstance(url, str) or not url or len(url) > 4_096:
            return jsonify({'error': 'A valid URL is required'}), 400
        result = analyzer.navigate_sandbox(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/sandbox/stop', methods=['POST'])
@csrf.exempt
def api_sandbox_stop():
    try:
        json_object()
        result = analyzer.stop_sandbox()
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/sandbox/scroll', methods=['POST'])
@csrf.exempt
def api_sandbox_scroll():
    try:
        data = json_object()
        direction = data.get('direction', 'down')
        if direction not in {'up', 'down'}:
            return jsonify({'error': 'direction must be up or down'}), 400
        result = analyzer.scroll_sandbox(direction)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# ---------------------------------------------------------------------------
# Execution Entry point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    from threading import Timer, Thread, Event
    import subprocess
    import tempfile
    import glob
    import shutil
    
    # Event to signal when Playwright Chromium binary is ready
    chromium_installed_event = Event()
    
    # PyInstaller environment path fix for Playwright
    # Force Playwright to search for browsers in the user's local AppData folder instead of the temporary extraction dir
    if getattr(sys, 'frozen', False):
        user_profile = os.environ.get('USERPROFILE') or os.environ.get('HOME') or ''
        os.environ['PLAYWRIGHT_BROWSERS_PATH'] = os.path.join(user_profile, 'AppData', 'Local', 'ms-playwright')

    def _find_chromium_executable():
        """
        Locate the Playwright-managed Chromium binary by scanning the ms-playwright directory.
        This avoids using sync_playwright() which has side effects and threading issues.
        Returns the path to chrome.exe or None.
        """
        pw_dir = os.environ.get('PLAYWRIGHT_BROWSERS_PATH', '')
        if not pw_dir:
            user_profile = os.environ.get('USERPROFILE') or os.environ.get('HOME') or ''
            pw_dir = os.path.join(user_profile, 'AppData', 'Local', 'ms-playwright')
        
        # Playwright stores Chromium as: ms-playwright/chromium-<version>/chrome-win/chrome.exe (or chrome-win64/chrome.exe)
        patterns = [
            os.path.join(pw_dir, 'chromium-*', 'chrome-win*', 'chrome.exe'),
            os.path.join(pw_dir, 'chromium-*', 'chrome-linux*', 'chrome'),
            os.path.join(pw_dir, 'chromium-*', 'chrome-mac*', 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
        ]
        for pattern in patterns:
            matches = glob.glob(pattern)
            if matches:
                # Use the newest version (last alphabetically)
                matches.sort()
                return matches[-1]
        return None

    # Auto-installation routine: verify if Chromium binary is installed, otherwise download it
    def check_and_install_playwright():
        try:
            # First check if the binary already exists on disk (fast, no side effects)
            chromium_path = _find_chromium_executable()
            if chromium_path and os.path.exists(chromium_path):
                print(f"[*] Playwright Chromium engine verified at: {chromium_path}")
                chromium_installed_event.set()
                return
            
            print("[!] Playwright Chromium driver not found. Starting automatic installation...")
            # Find the playwright CLI module bundled inside the EXE or virtualenv
            import playwright
            pw_package_dir = os.path.dirname(playwright.__file__)
            pw_cli = os.path.join(pw_package_dir, '__main__.py')
            
            if getattr(sys, 'frozen', False):
                # In frozen mode, use the playwright CLI script directly with the bundled Python
                pw_driver_dir = os.path.join(pw_package_dir, 'driver')
                node_exe = os.path.join(pw_driver_dir, 'node.exe')
                cli_js = os.path.join(pw_driver_dir, 'package', 'cli.js')
                
                if os.path.exists(node_exe) and os.path.exists(cli_js):
                    subprocess.run([node_exe, cli_js, 'install', 'chromium'], check=True, timeout=120)
                    print("[*] Playwright Chromium engine installed successfully!")
                    chromium_installed_event.set()
                else:
                    print(f"[x] Playwright driver not found in bundled package. Run 'playwright install chromium' manually.")
            else:
                # Non-frozen (development) mode: safe to use sys.executable
                subprocess.run([sys.executable, '-m', 'playwright', 'install', 'chromium'], check=True, timeout=120)
                print("[*] Playwright Chromium engine installed successfully!")
                chromium_installed_event.set()
        except Exception as e:
            print(f"[x] Auto-install failed: {e}")
            print("[x] Please run 'playwright install chromium' manually for sandbox features.")

    # Run check in a background thread to prevent delaying server startup
    Thread(target=check_and_install_playwright, daemon=True).start()

    def open_browser(app_port):
        """
        Open the Email Assessor dashboard in its own isolated Chromium window.
        This deliberately bypasses the OS default browser (Brave, Edge, Firefox, etc.)
        so the app always runs inside its own controlled Chromium environment.
        
        If Chromium is not installed yet (e.g. first run), it waits for the background
        installation to finish, then automatically launches the dedicated window.
        """
        # If running inside a Docker container, do not attempt to open any browser window.
        # The user will access it via http://localhost:5000 on the host.
        if os.path.exists('/.dockerenv') or os.environ.get('IS_DOCKER') == 'true':
            print("")
            print("  ================================================================")
            print("  [*] Email Assessor running securely inside Docker!")
            print("  [*] Access the dashboard from your host machine browser at:")
            print("  [*]   http://localhost:5000")
            print("  ================================================================")
            print("")
            return

        # Check if we need to wait for installation thread to finish
        chromium_path = _find_chromium_executable()
        if not (chromium_path and os.path.exists(chromium_path)):
            print("")
            print("  ================================================================")
            print("  [!] Embedded Chromium is not yet installed.")
            print("  [!] Downloading and configuring the engine in the background...")
            print("  [!] The dashboard will open automatically in its dedicated window")
            print("  [!] as soon as the installation is ready.")
            print("  ================================================================")
            print("")
            
            # Wait for background installation thread to complete (up to 120s timeout)
            chromium_installed_event.wait(timeout=120)
            chromium_path = _find_chromium_executable()

        if chromium_path and os.path.exists(chromium_path):
            try:
                # Create an isolated temporary user-data-dir so the embedded Chromium:
                # 1. Never shares profile data with the user's Edge/Chrome/Brave
                # 2. Won't try to restore old sessions (prevents infinite tab spawning)
                # 3. Won't show "set as default browser" prompts
                user_data_dir = tempfile.mkdtemp(prefix='email_assessor_chromium_profile_')

                browser_process = subprocess.Popen([
                    chromium_path,
                    f'--app=http://127.0.0.1:{app_port}',
                    f'--user-data-dir={user_data_dir}',
                    '--window-size=1280,900',
                    '--disable-extensions',
                    '--no-first-run',
                    '--no-default-browser-check',
                    '--disable-background-networking',
                    '--disable-sync',
                    '--disable-session-crashed-bubble',
                    '--disable-infobars',
                    '--disable-features=TranslateUI',
                ])

                # Closing the dedicated app window is an explicit application
                # exit signal. Monitor that owned process instead of trusting a
                # web-page unload event, which also fires on harmless refreshes.
                def stop_after_app_window_closes():
                    browser_process.wait()
                    shutil.rmtree(user_data_dir, ignore_errors=True)
                    os._exit(0)

                Thread(target=stop_after_app_window_closes, daemon=True).start()
                print("[*] Opened Email Assessor in its own isolated Chromium window.")
                return
            except Exception as e:
                print(f"[!] Could not launch embedded Chromium window: {e}")
        
        # Fallback: Open in the system default browser ONLY if the installer failed/timed out
        import webbrowser
        print("")
        print("  ================================================================")
        print("  [!] Failed to load embedded Chromium. Falling back to default")
        print("  [!] browser for session access.")
        print("  ================================================================")
        print("")
        webbrowser.open(f'http://127.0.0.1:{app_port}')

    # Bind to 0.0.0.0 inside Docker to allow port-forwarding, default to 127.0.0.1 for native/EXE runs
    is_docker = os.path.exists('/.dockerenv') or os.environ.get('IS_DOCKER') == 'true'
    bind_host = '0.0.0.0' if is_docker else '127.0.0.1'
    server, app_port = create_app_server(bind_host, is_docker=is_docker)

    display_host = 'localhost' if is_docker else '127.0.0.1'
    print(f"================================================================")
    print(f"[*] Email Assessor running securely at http://{display_host}:{app_port}")
    print(f"[*] Opening in a dedicated Chromium window (not your default browser).")
    print(f"[*] Close the app window or press Ctrl+C in this terminal to exit.")
    print(f"================================================================")

    # The server is already bound, so this window can never be opened against
    # an unrelated process that happened to own the preferred port.
    Timer(1.0, open_browser, args=(app_port,)).start()
    try:
        server.serve_forever()
    finally:
        server.server_close()
