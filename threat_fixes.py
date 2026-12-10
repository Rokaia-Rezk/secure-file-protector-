"""Fixes for the Threat Model gaps, standalone. Run:  python threat_fixes.py"""
import json
import os
import smtplib
import ssl
import time
from datetime import datetime
from email.message import EmailMessage

MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 60
STATE_PATH = "lock_state.json"
LOG_PATH = "security_log.txt"

# T10: no passwords inside the code, read them from environment variables
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "")
SENDER_APP_PASSWORD = os.environ.get("SENDER_APP_PASSWORD", "")


# T11: keep a record of every security event
def log_event(text):
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "  " + text + "\n")


# T8: the counter is saved, so a new click or a restart does not reset it
def load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(**changes):
    state = load_state()
    state.update(changes)
    with open(STATE_PATH, "w", encoding="utf-8") as f:
        json.dump(state, f)


def seconds_locked():
    return max(0, int(load_state().get("locked_until", 0) - time.time() + 0.999))


def register_failure():
    """Returns True when this failure locks the file."""
    failed = load_state().get("failed", 0) + 1
    log_event("Wrong password (attempt " + str(failed) + ")")
    if failed >= MAX_ATTEMPTS:
        # T12: the lockout also limits how often alert emails can be sent
        save_state(failed=0, locked_until=time.time() + LOCKOUT_SECONDS)
        log_event("File LOCKED for " + str(LOCKOUT_SECONDS) + " seconds")
        return True
    save_state(failed=failed)
    return False


def register_success():
    save_state(failed=0, locked_until=0)
    log_event("Correct password, access granted")


# T5: verify the server certificate while sending the alert
def send_alert_email(attempts, to_email):
    if not SENDER_EMAIL or not SENDER_APP_PASSWORD:
        raise RuntimeError("Set SENDER_EMAIL and SENDER_APP_PASSWORD environment variables first.")
    msg = EmailMessage()
    msg["Subject"] = "WARNING: Someone tried to open your protected file"
    msg["From"] = SENDER_EMAIL
    msg["To"] = to_email
    msg.set_content(
        "Warning: someone tried to open your protected file and failed "
        + str(attempts)
        + " times.\nTime: "
        + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        + "\nThe file was NOT decrypted and access was denied."
    )
    smtp_pass = SENDER_APP_PASSWORD.replace(" ", "")
    context = ssl.create_default_context()
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20, context=context) as server:
            server.login(SENDER_EMAIL, smtp_pass)
            server.send_message(msg)
    except (smtplib.SMTPServerDisconnected, ConnectionError, TimeoutError):
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.starttls(context=context)
            server.login(SENDER_EMAIL, smtp_pass)
            server.send_message(msg)


if __name__ == "__main__":
    save_state(failed=0, locked_until=0)
    for i in range(1, MAX_ATTEMPTS + 1):
        print("Failure", i, "-> locked:", register_failure())
    print("Seconds left in lockout:", seconds_locked())
    print("See", LOG_PATH)
