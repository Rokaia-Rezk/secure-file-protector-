"""Web version of Secure File Protector.  Run:  streamlit run streamlit_app.py

Same screen as the desktop program (is33.py), in the same order:
  Settings (email, password, algorithm, strength)  ->  Actions (1 Encrypt, 2 Show Encrypted Text,
  3 Show Key, 4 Unlock File)  ->  status bar.   New: the source can be a file OR a link,
  and a Security log + Threat Model tab.
"""
import html
import threading

import streamlit as st

import core
import design

st.set_page_config(page_title="Secure File Protector", page_icon="🔐")
st.markdown(design.css() + design.HEADER, unsafe_allow_html=True)


@st.cache_resource
def server_store():
    """Kept on the server, so refreshing the page does NOT reset attempts (T8)."""
    return {"emails": {}, "lock": threading.Lock()}


def secret(name):
    try:
        return st.secrets[name]
    except Exception:
        return ""


def status(text, kind="info"):
    color = {"ok": "#166534", "bad": "#991b1b", "info": "#5a3a42"}[kind]
    st.markdown(
        f"<div style='background:rgba(255,255,255,.7);border-left:4px solid {color};color:{color};"
        f"padding:8px 12px;border-radius:8px;margin:10px 0'>{html.escape(text)}</div>",
        unsafe_allow_html=True)


S = st.session_state
S.setdefault("enc", None)        # {"inner","algo","password","email","name"}
S.setdefault("view", None)       # "text" | "key" | None
S.setdefault("unlocked", None)   # (name, data)
S.setdefault("msg", ("Not encrypted yet", "info"))

settings_tab, threat_tab = st.tabs(["Secure File Protector", "Threat Model"])

with settings_tab:
    # ---------------- Settings ----------------
    st.subheader("Settings")
    email = st.text_input("Email for alerts").strip()
    show_pw = st.checkbox("Show password")
    password = st.text_input("File password", type="default" if show_pw else "password")
    algo = st.selectbox("Algorithm", core.ALGOS, index=1)
    if algo == "DES-CBC":
        st.warning("DES is weak (56-bit key). For study only.")
    score, label, tips = core.check_password_strength(password) if password else (0, "-", [])
    st.progress(score / 5, text="Strength: " + label)
    for t in tips if password else []:
        st.caption("• " + t)

    # ---------------- Source: file OR link ----------------
    st.subheader("Source")
    mode = st.radio("Encrypt a", ["File", "Link"], horizontal=True, label_visibility="collapsed")
    uploaded = link = None
    if mode == "File":
        uploaded = st.file_uploader("Choose a file")
    else:
        link = st.text_input("Link (http:// or https://)", placeholder="https://example.com/file.pdf").strip()

    # ---------------- Actions ----------------
    st.subheader("Actions")
    ok_medium = True
    if password and score == 3:
        ok_medium = st.checkbox("Medium password. Continue anyway?")
    c1, c2 = st.columns(2)
    do_encrypt = c1.button("1) Encrypt File", type="primary", use_container_width=True)
    do_text = c2.button("2) Show Encrypted Text", use_container_width=True)
    do_key = c1.button("3) Show Key", use_container_width=True)
    do_unlock = c2.button("4) Unlock File", use_container_width=True)

    if do_encrypt:
        S.view = S.unlocked = None
        try:
            if not core.valid_email(email):
                raise ValueError("Enter a valid email address.")
            if not password:
                raise ValueError("Enter a password for the file.")
            if score <= 2:
                raise ValueError("Weak password (" + label + ", " + str(score) + "/5). "
                                 + " ".join(tips) + " Choose a stronger password.")
            if not ok_medium:
                raise ValueError("Tick 'Continue anyway' to use a medium password.")
            if mode == "File":
                if uploaded is None:
                    raise ValueError("Choose a file first.")
                data, name = uploaded.getvalue(), uploaded.name
            else:
                if not link:
                    raise ValueError("Paste a link first.")
                with st.spinner("Downloading the link..."):
                    data, name = core.fetch_link(link)
            inner = core.encrypt_bytes(data, password, algo)
            key = core.file_key(inner)
            server_store()["emails"][key] = email
            core.log_event(key, "File encrypted with " + algo)
            S.enc = dict(inner=inner, algo=algo, password=password, email=email, name=name)
            S.msg = ("Encrypted with " + algo + " (password: " + label + "). Warnings go to: " + email, "ok")
        except ValueError as e:
            S.msg = (str(e), "bad")

    if do_text:
        S.view = "text" if S.enc else None
        if not S.enc:
            S.msg = ("Click Encrypt File first.", "bad")
    if do_key:
        S.view = "key" if S.enc else None
        if not S.enc:
            S.msg = ("Click Encrypt File first.", "bad")
    if do_unlock:
        S.view = "unlock"
        S.unlocked = None
        if not S.enc:
            S.msg = ("Click Encrypt File first, or upload a .enc file below.", "info")

    status(*S.msg)

    # ---------------- Results ----------------
    if S.enc:
        e = S.enc
        st.download_button("Download encrypted file (.enc)", core.pack_file(e["inner"], e["algo"]),
                           file_name=e["name"] + ".enc")
        if S.view == "text":
            st.code(core.show_encrypted_text(e["inner"], e["algo"]), wrap_lines=True)
        if S.view == "key":
            st.code("ENCRYPTION KEY (" + e["algo"] + ", from password + salt):\n\n"
                    + core.show_key_hex(e["password"], e["inner"], e["algo"]), wrap_lines=True)

    # ---------------- Unlock ----------------
    if S.view == "unlock":
        st.subheader("Unlock File")
        up = st.file_uploader("Use a saved .enc file (leave empty to use the file you just encrypted)",
                              type=["enc"], key="locked")
        target = None
        if up is not None:
            try:
                algo_u, inner_u = core.unpack_file(up.getvalue())
                target = dict(inner=inner_u, algo=algo_u, name=up.name.removesuffix(".enc"), email=email)
            except ValueError as err:
                st.error(str(err))
        elif S.enc:
            target = S.enc
        if target:
            key = core.file_key(target["inner"])
            alert_to = server_store()["emails"].get(key) or target.get("email") or email
            left = core.seconds_locked(key)
            if left:
                st.error(f"File is locked. Try again in {left} seconds.")
            else:
                used = core.failed_count(key)
                with st.form("unlock_form", clear_on_submit=True):
                    attempt = st.text_input(
                        f"Enter password (attempt {used + 1} of {core.MAX_ATTEMPTS}):", type="password")
                    go = st.form_submit_button("Unlock File")
                if go:
                    with server_store()["lock"]:
                        res, data, info = core.try_unlock(target["inner"], attempt, target["algo"])
                    if res == "ok":
                        S.unlocked = (core.fix_name(target["name"], data), data)
                        S.msg = ("Access granted. Correct password.", "ok")
                        st.rerun()
                    elif res == "wrong":
                        st.warning(f"Wrong password. {core.MAX_ATTEMPTS - info} attempt(s) left.")
                    else:
                        txt = f"Access denied. All {core.MAX_ATTEMPTS} attempts failed. File locked for {core.LOCKOUT_SECONDS} seconds."
                        sender = secret("SENDER_EMAIL") or core.SENDER_EMAIL
                        pw = secret("SENDER_APP_PASSWORD") or core.SENDER_APP_PASSWORD
                        if core.valid_email(alert_to or ""):
                            try:
                                core.send_alert_email(core.MAX_ATTEMPTS, alert_to, sender, pw)
                                core.log_event(key, "Warning email sent")
                                txt += " A warning email was sent to: " + alert_to
                            except Exception as ex:
                                core.log_event(key, "Warning email FAILED: " + type(ex).__name__)
                                txt += " Could not send the email (check the email settings)."
                        else:
                            txt += " No valid owner email, so no warning was sent."
                        st.error(txt)

    if S.unlocked:
        name, data = S.unlocked
        st.success("Access granted.")
        st.download_button("Download original file", data, file_name=name)
        try:
            st.text_area("Decrypted File", data.decode("utf-8"), height=200)
        except UnicodeDecodeError:
            st.info("This file is not plain text, so it cannot be displayed.")

    # ---------------- Security log (T11) ----------------
    with st.expander("Security log"):
        lines = core.read_log(core.file_key(S.enc["inner"])) if S.enc else core.read_log()
        st.code("\n".join(lines[-40:]) or "No events yet.")

with threat_tab:
    st.subheader("Threat Model: what is protected and how")
    st.table([
        {"ID": "T5", "Threat": "Fake mail server steals the login", "Fix": "Server certificate verified (ssl.create_default_context)", "STRIDE": "Spoofing / Info disclosure"},
        {"ID": "T8", "Threat": "Guess passwords, reset the counter by restart or new click", "Fix": "Counter + lock time saved per file (by salt)", "STRIDE": "Spoofing"},
        {"ID": "T10", "Threat": "Passwords written inside the code", "Fix": "Read from environment variables / Streamlit Secrets", "STRIDE": "Info disclosure"},
        {"ID": "T11", "Threat": "No trace of what happened", "Fix": "Every event is logged with time", "STRIDE": "Repudiation"},
        {"ID": "T12", "Threat": "Alert emails used to flood a victim", "Fix": "Lock limits how many emails are sent", "STRIDE": "Denial of service"},
        {"ID": "L1-L4", "Threat": "Link used to reach internal servers (SSRF)", "Fix": "Private addresses blocked, redirects re-checked, 25 MB limit, only http(s) on 80/443", "STRIDE": "Info disclosure / DoS"},
        {"ID": "-", "Threat": "Encrypted file edited", "Fix": "GCM tag / HMAC / Fernet reject any change", "STRIDE": "Tampering"},
    ])
    st.caption("Use test files only. Uploaded files and links are processed on the server.")
