"""Web version of Secure File Protector.  Run:  streamlit run streamlit_app.py"""
import hashlib
import threading
import time
from datetime import datetime

import streamlit as st

import design
import threat_fixes
from aes_des import ALGORITHMS, InvalidToken, decrypt_bytes, derive_bytes, encrypt_bytes
from checks import check_password_strength, fix_name, valid_email

MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 60

st.set_page_config(page_title="Secure File Protector", page_icon="🔐")


# Kept on the server, so refreshing the page does NOT reset the attempts
@st.cache_resource
def server_store():
    return {"files": {}, "lock": threading.Lock()}


def record_for(blob):
    files = server_store()["files"]
    return files.setdefault(hashlib.sha256(blob).hexdigest(), {"email": None, "failed": 0, "until": 0, "log": []})


def log(record, text):
    record["log"].append(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "  " + text)


def alert_owner(record):
    try:
        for name in ("SENDER_EMAIL", "SENDER_APP_PASSWORD"):
            if name in st.secrets:
                setattr(threat_fixes, name, st.secrets[name])
    except FileNotFoundError:
        pass
    if not record["email"]:
        return "No owner email is saved for this file."
    try:
        threat_fixes.send_alert_email(MAX_ATTEMPTS, record["email"])
        log(record, "Warning email sent")
        return "A warning email was sent to the owner."
    except Exception as e:
        log(record, "Warning email FAILED: " + type(e).__name__)
        return "The warning email could not be sent (check the email settings)."


def try_password(blob, password):
    """Returns the decrypted data, or None after showing why it failed."""
    with server_store()["lock"]:
        record = record_for(blob)
        left = int(record["until"] - time.time()) + 1
        if record["until"] > time.time():
            st.error(f"File is locked. Try again in {left} seconds.")
            return None
        try:
            data = decrypt_bytes(blob, password)
        except InvalidToken:
            record["failed"] += 1
            log(record, f"Wrong password (attempt {record['failed']})")
            if record["failed"] >= MAX_ATTEMPTS:
                record.update(failed=0, until=time.time() + LOCKOUT_SECONDS)
                log(record, "File LOCKED")
                st.error(f"Access denied. Locked for {LOCKOUT_SECONDS} seconds. " + alert_owner(record))
            else:
                st.warning(f"Wrong password. {MAX_ATTEMPTS - record['failed']} attempt(s) left.")
            return None
        record.update(failed=0, until=0)
        log(record, "Correct password, access granted")
        return data


st.markdown(design.css() + design.HEADER, unsafe_allow_html=True)
encrypt_tab, unlock_tab = st.tabs(["1) Encrypt a file", "2) Unlock a file"])

with encrypt_tab:
    uploaded = st.file_uploader("Choose a file", key="plain")
    email = st.text_input("Email to receive the warning").strip()
    password = st.text_input("Password for the file", type="password")
    algorithm = st.radio("Encryption algorithm", ["AES", "DES", "Fernet"], horizontal=True)
    if algorithm == "DES":
        st.warning("DES is weak (56-bit key). For study only.")
    if password:
        score, label, tips = check_password_strength(password)
        st.progress(score / 5, text=f"Password strength: {label} ({score}/5)")
        for tip in tips:
            st.caption("• " + tip)

    if st.button("Encrypt File", type="primary"):
        if uploaded is None:
            st.error("Choose a file first.")
        elif not valid_email(email):
            st.error("Enter a valid email address.")
        elif check_password_strength(password)[0] <= 2:
            st.error("Choose a stronger password.")
        else:
            blob = encrypt_bytes(uploaded.getvalue(), password, algorithm)
            record = record_for(blob)
            record["email"] = email
            log(record, "File encrypted with " + algorithm)
            st.session_state.result = (uploaded.name, blob)

    if "result" in st.session_state:
        name, blob = st.session_state.result
        st.success(f"{name} encrypted successfully.")
        st.download_button("Download encrypted file", blob, file_name=name + ".enc")
        with st.expander("Show encrypted data"):
            st.code("SALT: " + blob[:16].hex() + "\n\nCONTENT: " + blob[17:][:600].hex(), wrap_lines=True)

with unlock_tab:
    locked_file = st.file_uploader("Choose the .enc file", type=["enc"], key="locked")
    if locked_file:
        blob = locked_file.getvalue()
        with st.form("unlock", clear_on_submit=True):
            attempt = st.text_input("Password", type="password")
            show_key = st.checkbox("Also show the encryption key")
            submitted = st.form_submit_button("Unlock File")
        if submitted:
            data = try_password(blob, attempt)
            if data is not None:
                st.success("Access granted.")
                st.download_button("Download original file", data, file_name=fix_name(locked_file.name.removesuffix(".enc"), data))
                try:
                    st.text_area("File content", data.decode("utf-8"), height=200)
                except UnicodeDecodeError:
                    st.info("This file is not plain text, so it cannot be displayed.")
                if show_key:
                    length = 8 if blob[16:17] == ALGORITHMS["DES"] else 32
                    st.code(derive_bytes(attempt, blob[:16], length).hex())
        with st.expander("Security log for this file"):
            st.code("\n".join(record_for(blob)["log"]) or "No events yet.")
