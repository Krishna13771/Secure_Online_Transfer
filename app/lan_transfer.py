# app/lan_transfer.py
from flask import Blueprint, render_template, request, redirect, url_for, flash, send_from_directory, jsonify, current_app
from flask_login import login_required, current_user, logout_user
import os, random, socket, shutil
from .transfer_storage import (
    has_encrypted_envelope,
    is_encrypted_upload,
    is_valid_file_id,
    is_valid_signing_public_key,
    has_valid_file_signature,
    has_valid_signature,
)

lan_bp = Blueprint('lan', __name__, url_prefix='/lan')

# single global to hold active session info (only one LAN session at a time)
ACTIVE_SESSIONS = {
    # structure example:
    # 'otp': 123456,
    # 'username': 'sender_name',
    # 'password': 'secretpass',
    # 'folder': '/abs/path/to/uploads/session_123456',
    # 'owner': current_user.id
}
BASE_UPLOAD_DIR = None


@lan_bp.before_app_request
def ensure_base_upload_dir():
    """Ensure base uploads dir exists and store it in BASE_UPLOAD_DIR"""
    global BASE_UPLOAD_DIR
    if not BASE_UPLOAD_DIR:
        BASE_UPLOAD_DIR = current_app.config.get('UPLOAD_FOLDER') or os.path.join(os.getcwd(), 'uploads')
        os.makedirs(BASE_UPLOAD_DIR, exist_ok=True)


def get_local_ip():
    """Return LAN IP (best-effort)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def clear_folder(path):
    """Safely remove a folder and everything inside it"""
    try:
        if path and os.path.exists(path):
            shutil.rmtree(path)
    except Exception as e:
        # don't fail hard; log to console
        print(f"[lan_transfer] error removing folder {path}: {e}")


@lan_bp.route('/create', methods=['GET', 'POST'])
@login_required
def create_session():
    """
    Sender creates a new LAN session.
    Behavior:
    - Removes any previous session folder (so old files won't be visible)
    - Creates new session_<OTP> folder under BASE_UPLOAD_DIR
    - Stores session info in ACTIVE_SESSIONS
    - Prints sender/receiver links + OTP to terminal (so sender can share)
    """
    global ACTIVE_SESSIONS, BASE_UPLOAD_DIR

    if request.method == 'POST':
        username = (request.form.get('username') or "").strip()
        password = (request.form.get('password') or "").strip()
        signer_public_key = request.form.get('signer_public_key', '')

        if not username or not password or not is_valid_signing_public_key(signer_public_key):
            flash("Provide session credentials and create the session over HTTPS with the current app.", "warning")
            return redirect(url_for('lan.create_session'))

        # Delete any previous session folder(s)
        # We remove only folders that match the naming convention session_<digits>
        if BASE_UPLOAD_DIR and os.path.exists(BASE_UPLOAD_DIR):
            for ent in os.listdir(BASE_UPLOAD_DIR):
                path = os.path.join(BASE_UPLOAD_DIR, ent)
                if os.path.isdir(path) and ent.startswith("session_"):
                    clear_folder(path)

        # create a new session folder for this LAN session
        otp = random.randint(100000, 999999)
        session_folder = os.path.join(BASE_UPLOAD_DIR, f"session_{otp}")
        os.makedirs(session_folder, exist_ok=True)

        # store session
        ACTIVE_SESSIONS.clear()
        ACTIVE_SESSIONS.update({
            "otp": otp,
            "username": username,
            "password": password,
            "folder": session_folder,
            "owner": current_user.get_id(),
            "signer_public_key": signer_public_key
        })

        ip = get_local_ip()
        flash("LAN Session created successfully! Share the receiver link and OTP.", "success")

        # Print the links (so sender can copy & share)
        print("\n===== LAN SESSION STARTED =====")
        print(f"Sender panel (local): http://127.0.0.1:5000/lan/panel")
        print(f"Receiver join link: http://{ip}:5000/lan/join")
        print(f"Username: {username}")
        print(f"Password: {password}")
        print(f"OTP: {otp}")
        print(f"Session folder: {session_folder}")
        print("=================================\n")

        return redirect(url_for('lan.panel'))

    return render_template('lan_create.html')


@lan_bp.route('/join', methods=['GET', 'POST'])
def join_session():
    """
    Receiver opens the join page (anyone on LAN).
    They must provide username + password + OTP as given by sender.
    """
    if request.method == 'POST':
        username = (request.form.get('username') or "").strip()
        password = (request.form.get('password') or "").strip()
        otp = (request.form.get('otp') or "").strip()

        if (not ACTIVE_SESSIONS
                or username != str(ACTIVE_SESSIONS.get('username'))
                or password != str(ACTIVE_SESSIONS.get('password'))
                or str(otp) != str(ACTIVE_SESSIONS.get('otp'))):
            flash("Invalid credentials or session not active.", "error")
            return redirect(url_for('lan.join_session'))

        flash("Connected to LAN session.", "success")
        return redirect(url_for('lan.panel'))

    # GET shows the join form
    return render_template('lan_join.html')


@lan_bp.before_request
def require_active_session_for_panel():
    """
    If user tries to access panel/upload/download/files while no active session exists,
    redirect to join/create page with message.
    """
    # allow create/join endpoints always
    allowed = ('lan.create_session', 'lan.join_session', 'lan.create', 'lan.join')
    # request.endpoint can be None in some contexts; guard against that
    endpoint = (request.endpoint or "")
    if endpoint.startswith('lan.') and endpoint not in allowed:
        # If there is no active session, redirect
        if not ACTIVE_SESSIONS:
            flash("Session expired or not active. Ask sender to create a new session.", "error")
            return redirect(url_for('lan.join_session'))


@lan_bp.route('/panel')
def panel():
    """
    Shared dashboard for sender & receivers.
    Lists files inside the current session folder (if any).
    """
    folder = ACTIVE_SESSIONS.get('folder')
    files = []
    if folder and os.path.exists(folder):
        files = sorted(os.listdir(folder))
    is_owner = current_user.is_authenticated and str(ACTIVE_SESSIONS.get('owner')) == str(current_user.get_id())
    return render_template(
        'lan_panel.html',
        files=files,
        session_info=ACTIVE_SESSIONS,
        is_owner=is_owner
    )


@lan_bp.route('/upload', methods=['POST'])
@login_required
def upload_file():
    """Store an encrypted file under an opaque client-generated ID."""
    folder = ACTIVE_SESSIONS.get('folder')
    if not folder:
        return jsonify({'error': 'No active session to upload to.'}), 404
    if str(ACTIVE_SESSIONS.get('owner')) != str(current_user.get_id()):
        return jsonify({'error': 'Only the session creator can upload and sign files.'}), 403
    if request.form.get('signer_public_key') != ACTIVE_SESSIONS.get('signer_public_key'):
        return jsonify({'error': 'The signing key does not match this session.'}), 400

    if 'file' not in request.files:
        return jsonify({'error': 'No file selected.'}), 400

    f = request.files['file']
    file_id = request.form.get('file_id', '')
    if not f or not is_valid_file_id(file_id):
        return jsonify({'error': 'Invalid encrypted file ID.'}), 400
    if not is_encrypted_upload(f):
        return jsonify({'error': 'Plaintext uploads are disabled; encrypted files are required.'}), 400
    if not has_valid_signature(f.stream, ACTIVE_SESSIONS['signer_public_key']):
        return jsonify({'error': 'The encrypted file signature is invalid.'}), 400

    save_path = os.path.join(folder, file_id)
    try:
        with open(save_path, 'xb') as destination:
            shutil.copyfileobj(f.stream, destination)
    except FileExistsError:
        return jsonify({'error': 'That encrypted file ID already exists.'}), 409
    return jsonify({'status': 'ok', 'file_id': file_id})


@lan_bp.route('/files', methods=['GET'])
def list_files():
    """Return JSON list of current session files (used by client if needed)."""
    folder = ACTIVE_SESSIONS.get('folder')
    if not folder or not os.path.exists(folder):
        return jsonify([])
    return jsonify(sorted(os.listdir(folder)))


@lan_bp.route('/download/<path:filename>')
def download_file(filename):
    """Download a file from the active session folder."""
    folder = ACTIVE_SESSIONS.get('folder')
    if not is_valid_file_id(filename):
        return jsonify({'error': 'File not found.'}), 404
    if not folder or not os.path.isfile(os.path.join(folder, filename)):
        return jsonify({'error': 'File not found or session ended.'}), 404
    if not has_encrypted_envelope(os.path.join(folder, filename)):
        return jsonify({'error': 'Plaintext file is unavailable for transfer.'}), 404
    if not has_valid_file_signature(
        os.path.join(folder, filename),
        ACTIVE_SESSIONS.get('signer_public_key', '')
    ):
        return jsonify({'error': 'File signature verification failed.'}), 404
    return send_from_directory(folder, filename, as_attachment=True, mimetype='application/octet-stream')


@lan_bp.route('/end', methods=['GET'])
@login_required
def end_session():
    """
    Sender ends the session (manual). This will:
    - delete the session folder and files
    - clear ACTIVE_SESSIONS
    - flash a message
    """
    # ensure only owner can end (simple check)
    owner = ACTIVE_SESSIONS.get('owner')
    # 'owner' may be missing if you didn't store it; allow current_user to end anyway if owner matches or not set
    if owner and str(owner) != str(current_user.get_id()):
        flash("Only the session owner can end the session.", "error")
        return redirect(url_for('lan.panel'))

    folder = ACTIVE_SESSIONS.get('folder')
    if folder:
        clear_folder(folder)

    ACTIVE_SESSIONS.clear()
    flash("Session ended and shared files removed.", "info")
    return redirect(url_for('main.dashboard'))

# --- export symbols for import in app.py ---
__all__ = ["ACTIVE_SESSIONS", "clear_folder"]


import shutil
import os

# 🔹 Global session dictionary
ACTIVE_SESSIONS = {}

def clear_folder(folder_path):
    """Safely delete all files & folders inside the given folder."""
    try:
        if os.path.exists(folder_path):
            shutil.rmtree(folder_path, ignore_errors=True)
            print(f"[cleanup] Folder deleted: {folder_path}")
        else:
            print(f"[cleanup] Folder not found: {folder_path}")
    except Exception as e:
        print(f"[cleanup error] Failed to delete {folder_path}: {e}")
