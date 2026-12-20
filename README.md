# Secure File Protector

Password-based file protection with lockout, email alerts and a threat model. Built as a group project for the Information Security course at the Faculty of Computers and Artificial Intelligence, Damietta University.

**Live demo:** <PASTE STREAMLIT LINK HERE>

## What it does

- Encrypts a file with a password using AES-256-GCM (default), DES or Fernet.
- Derives the key with PBKDF2-SHA256, 480,000 rounds, so every guess is slow.
- Refuses weak passwords and checks the email format first.
- Locks the file for 60 seconds after 3 wrong passwords and emails the owner a warning.
- Logs every security event with its time.
- Accepts an uploaded file or a link. Links are downloaded safely: private and local addresses are blocked, every redirect is re-checked, only http/https on ports 80 and 443, 25 MB limit.
- Shows the threat model in its own tab inside the app.

## How to use it

1. Enter an alert email, a password and an algorithm.
2. Upload a file or paste a link.
3. Click **Encrypt File**, then download the `.enc` file.
4. To open it, click **Unlock File**, choose the `.enc` file and type the password.

## Threat model

We used the STRIDE method. The full table is in the app's *Threat Model* tab. Main points:

- **Password guessing:** the attempt counter and lock time are saved and tied to the file, so refreshing the page does not reset them.
- **Fake mail server:** the server certificate is verified before sending the alert.
- **Leaked credentials:** email credentials are read from environment variables or Streamlit Secrets, never from the code.
- **No trace of attempts:** every event is logged.
- **Alert flooding:** the warning email is sent once, at the third wrong attempt per file.
- **Offline guessing of a stolen `.enc` file:** strong password required, random salt, slow PBKDF2.
- **Edited encrypted file:** any change fails decryption (AES-GCM tag, or HMAC for Fernet and DES).
- **Link abuse (SSRF):** the link checks listed above.

## Known limits

- The lock protects the app, not the file. Someone holding a copy can guess outside the app, so a strong password matters.
- On a public link anyone can type another person's email and trigger a warning. Use a dedicated email and close the app after the demo.
- Email is checked for format only, not for existence.
- Files and links are processed on the server, so use test files only.
- The counter and log live in files on the server, and a restart clears them.
- DES is included only for study and comparison. A forgotten password cannot be recovered.

## Run it locally

```bash
pip install -r requirements.txt
python -m streamlit run streamlit_app.py
```

For email alerts, set `SENDER_EMAIL` and `SENDER_APP_PASSWORD` as environment variables or in `.streamlit/secrets.toml`. Never put real credentials in the code.

## Files

- `streamlit_app.py`: the web page
- `core.py`: encryption, checks, link fetching, lockout, log, email
- `design.py`: colors, font and the flowers drawn in code

## Team

Information Security course, supervised by Dr. Nesma Ibrahim.

| Member | Contribution |
|---|---|
| Rokaia Rezk | Led the threat-model analysis and implemented its fixes in the code. Built the front end and user interface in Streamlit, and handled the GitHub repository and deployment. |
| Yomna Waleed | Built the core project code and the foundational encryption logic that the system builds upon. |
| Sama Mahmoud | Expanded the encryption algorithms and helped match algorithm choices to different file types and use cases. |
| Nada Etman | Created the Tkinter interface code that served as the compact blueprint and reference for the app's UI layout and fields. |
| Abrar Gomaa | Handled the network side: captured and traced traffic with Wireshark to analyze and clarify network behavior and differences during execution. |
