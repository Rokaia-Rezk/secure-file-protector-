"""Core logic of Secure File Protector, shared by the desktop version and the web version.

The functions derive_key, encrypt_bytes, decrypt_bytes, valid_email and
check_password_strength are Yomna's original code from is33.py, UNCHANGED.
Everything else is an addition and is marked with its threat number (T..)
or with LINK / FILE FORMAT.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime
from email.message import EmailMessage

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:  # newer versions of the cryptography library
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # older versions
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES


# ==================================================
#  KEY GENERATION, ENCRYPTION & VALIDATION  (Yomna's original code)
# ==================================================

# T10: the email login is NOT written in the code. Set these two environment variables instead.
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "")
SENDER_APP_PASSWORD = os.environ.get("SENDER_APP_PASSWORD", "")
MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 60
ITERATIONS = 480000
ALGOS = ["AES-128 (Fernet)", "AES-256-GCM", "DES-CBC"]


def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data, password, algo):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    if algo == "AES-256-GCM":
        nonce = os.urandom(12)
        return salt + nonce + AESGCM(key).encrypt(nonce, data, None)
    if algo == "DES-CBC":
        # DES uses the first 8 bytes of the key; the rest signs the data (HMAC)
        iv, pad = os.urandom(8), padding.PKCS7(64).padder()
        enc = Cipher(TripleDES(key[:8] * 3), modes.CBC(iv)).encryptor()
        body = iv + enc.update(pad.update(data) + pad.finalize()) + enc.finalize()
        return salt + body + hmac.new(key[8:], salt + body, hashlib.sha256).digest()
    return salt + Fernet(base64.urlsafe_b64encode(key)).encrypt(data)


def decrypt_bytes(blob, password, algo):
    salt, body = blob[:16], blob[16:]
    key = derive_key(password, salt)
    if algo == "AES-256-GCM":
        return AESGCM(key).decrypt(body[:12], body[12:], None)
    if algo == "DES-CBC":
        body, tag = body[:-32], body[-32:]
        if not hmac.compare_digest(tag, hmac.new(key[8:], salt + body, hashlib.sha256).digest()):
            raise InvalidToken
        dec = Cipher(TripleDES(key[:8] * 3), modes.CBC(body[:8])).decryptor()
        unpad = padding.PKCS7(64).unpadder()
        return unpad.update(dec.update(body[8:]) + dec.finalize()) + unpad.finalize()
    return Fernet(base64.urlsafe_b64encode(key)).decrypt(body)


def valid_email(value):
    return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) is not None


def check_password_strength(password):
    """Returns (score out of 5, strength label, list of tips)."""
    score = 0
    tips = []

    if len(password) >= 8:
        score += 1
    else:
        tips.append("Use at least 8 characters.")

    if len(password) >= 12:
        score += 1
    else:
        tips.append("12 characters or more is much stronger.")

    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password):
        score += 1
    else:
        tips.append("Mix uppercase and lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        tips.append("Add at least one number.")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        tips.append("Add at least one symbol (e.g. !@#$).")

    common = ["password", "123456", "qwerty", "admin", "letmein", "welcome"]
    if password.lower() in common or re.fullmatch(r"(.)\1+", password):
        score = 0
        tips.append("This password is too common or repetitive.")

    if score <= 1:
        label = "Very Weak"
    elif score == 2:
        label = "Weak"
    elif score == 3:
        label = "Medium"
    elif score == 4:
        label = "Strong"
    else:
        label = "Very Strong"

    return score, label, tips


# ==================================================
#  FILE FORMAT of a saved .enc file (new)
#  "SFP1" + 1 byte algorithm + the exact output of encrypt_bytes
#  The original program kept the algorithm in memory; a saved file has to remember it.
# ==================================================

FORMAT_ID = b"SFP1"
ALGO_CODES = {"AES-128 (Fernet)": b"F", "AES-256-GCM": b"A", "DES-CBC": b"D"}
DECRYPT_ERRORS = (InvalidToken, InvalidTag, ValueError)


def pack_file(inner, algo):
    return FORMAT_ID + ALGO_CODES[algo] + inner


def unpack_file(blob):
    """Returns (algorithm name, inner bytes). Raises ValueError if this is not our file."""
    if blob[:4] != FORMAT_ID or len(blob) < 21:
        raise ValueError("This is not a Secure File Protector file.")
    for name, code in ALGO_CODES.items():
        if blob[4:5] == code:
            return name, blob[5:]
    raise ValueError("Unknown algorithm in this file.")


def show_key_hex(password, inner, algo):
    """Same as the original 'Show Key' button."""
    key = derive_key(password, inner[:16])
    return (key[:8] if algo == "DES-CBC" else key).hex()


def show_encrypted_text(inner, algo):
    """Same text as the original 'Show Encrypted Text' button."""
    return ("ALGORITHM: " + algo + "\n\nSALT (random):\n" + inner[:16].hex()
            + "\n\nENCRYPTED CONTENT:\n" + base64.b64encode(inner[16:]).decode("ascii"))


# Known file types, so an unlocked file gets the right extension again
TYPE_MAGIC = [(b"%PDF-", ".pdf"), (b"\x89PNG", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"GIF8", ".gif")]


def fix_name(name, data):
    for magic, ext in TYPE_MAGIC:
        if data.startswith(magic):
            if name.lower().endswith(ext) or (ext == ".jpg" and name.lower().endswith(".jpeg")):
                return name
            return (name.rsplit(".", 1)[0] if "." in name else name) + ext
    return name


# ==================================================
#  LINK: the source can be a file OR a link (new)
#  L1 private addresses blocked, L2 redirects re-checked, L3 size limit, L4 only http(s) on 80/443
# ==================================================

MAX_DOWNLOAD = 25 * 1024 * 1024


def _check_public(host):
    """L1: a link may only point to public internet addresses (stops SSRF)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError("Could not find this address.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global:
            raise ValueError("Links to private or local addresses are blocked.")


def check_link(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:      # L4
        raise ValueError("Only http:// and https:// links are allowed.")
    if parts.port not in (None, 80, 443):                                # L4
        raise ValueError("Only the standard web ports (80, 443) are allowed.")
    _check_public(parts.hostname)
    return parts


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_link(newurl)  # L2: every redirect is checked again
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_link(url):
    """Downloads a link. Returns (bytes, file name)."""
    parts = check_link(url)
    opener = urllib.request.build_opener(_SafeRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "SecureFileProtector/1.0"})
    try:
        with opener.open(req, timeout=15) as resp:
            data = resp.read(MAX_DOWNLOAD + 1)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError("Could not download the link (" + type(e).__name__ + ").")
    if len(data) > MAX_DOWNLOAD:                                         # L3
        raise ValueError("The link is bigger than 25 MB.")
    name = os.path.basename(urllib.parse.unquote(parts.path)) or parts.hostname
    return data, name


# ==================================================
#  LOCKOUT STATE AND SECURITY LOG (T8, T11, T12)
# ==================================================

DATA_DIR = os.environ.get("SFP_DATA_DIR") or os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.path.join(DATA_DIR, "lock_state.json")
LOG_PATH = os.path.join(DATA_DIR, "security_log.txt")
_lock = threading.RLock()
_memory = {"state": {}, "log": []}  # used only if the disk cannot be written


def file_key(inner):
    """T8: the counter belongs to the SALT, so editing the file cannot give it a fresh counter."""
    return hashlib.sha256(inner[:16]).hexdigest()[:16]


def _load():
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return dict(_memory["state"])


def _save(state):
    _memory["state"] = dict(state)
    try:
        with open(STATE_PATH, "w", encoding="utf-8") as f:
            json.dump(state, f)
    except OSError:
        pass


def log_event(key, text):
    """T11: every security event is recorded with the time."""
    line = datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "  [" + key + "]  " + text
    with _lock:
        _memory["log"].append(line)
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def read_log(key=None):
    with _lock:
        try:
            with open(LOG_PATH, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = list(_memory["log"])
    return [l for l in lines if key is None or "[" + key + "]" in l]


def seconds_locked(key):
    """T8: the lock time is saved, so a new click or a restart does not remove it."""
    with _lock:
        until = _load().get(key, {}).get("locked_until", 0)
    return max(0, int(until - time.time() + 0.999))


def failed_count(key):
    with _lock:
        return _load().get(key, {}).get("failed", 0)


def register_failure(key):
    """Counts a wrong password. Returns (failed so far, True if this one locked the file)."""
    with _lock:
        state = _load()
        rec = state.setdefault(key, {"failed": 0, "locked_until": 0})
        rec["failed"] += 1
        failed, locked = rec["failed"], rec["failed"] >= MAX_ATTEMPTS
        if locked:
            rec.update(failed=0, locked_until=time.time() + LOCKOUT_SECONDS)
        _save(state)
    log_event(key, "Wrong password (attempt " + str(failed) + ")")
    if locked:
        log_event(key, "File LOCKED for " + str(LOCKOUT_SECONDS) + " seconds")
    return failed, locked


def register_success(key):
    with _lock:
        state = _load()
        state[key] = {"failed": 0, "locked_until": 0}
        _save(state)
    log_event(key, "Correct password, access granted")


def try_unlock(inner, password, algo):
    """One password attempt with lockout. Returns (status, data, info)
    status: 'ok' | 'wrong' | 'locked' ; info: attempts used / seconds left."""
    key = file_key(inner)
    left = seconds_locked(key)
    if left:
        log_event(key, "Attempt refused: file is locked (" + str(left) + " s left)")
        return "locked", None, left
    try:
        data = decrypt_bytes(inner, password, algo)
    except DECRYPT_ERRORS:
        failed, locked = register_failure(key)
        return ("locked" if locked else "wrong"), None, (LOCKOUT_SECONDS if locked else failed)
    register_success(key)
    return "ok", data, 0


# ==================================================
#  EMAIL ALERT  (T5: certificate is verified, T10: login from environment)
# ==================================================

def send_alert_email(attempts, to_email, sender=None, app_password=None):
    sender = sender or SENDER_EMAIL
    smtp_pass = (app_password or SENDER_APP_PASSWORD).replace(" ", "")
    if not sender or not smtp_pass:
        raise RuntimeError("Set SENDER_EMAIL and SENDER_APP_PASSWORD first.")
    msg = EmailMessage()
    msg["Subject"] = "WARNING: Someone tried to open your protected file"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        "Warning: someone tried to open your protected file and failed "
        + str(attempts)
        + " times.\nTime: "
        + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        + "\nThe file was NOT decrypted and access was denied."
    )
    context = ssl.create_default_context()
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20, context=context) as server:
            server.login(sender, smtp_pass)
            server.send_message(msg)
    except (smtplib.SMTPServerDisconnected, ConnectionError, TimeoutError):
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.starttls(context=context)
            server.login(sender, smtp_pass)
            server.send_message(msg)
