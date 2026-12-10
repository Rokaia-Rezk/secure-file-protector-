"""AES and DES encryption, standalone. Run:  python aes_des.py
Install once:  pip install pycryptodome cryptography
"""
import base64
import os

from Crypto.Cipher import AES, DES
from Crypto.Hash import HMAC, SHA256
from Crypto.Util.Padding import pad, unpad
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 480000

# One byte stored in the encrypted data to remember which algorithm was used
ALGORITHMS = {"Fernet": b"F", "AES": b"A", "DES": b"D"}


def derive_bytes(password, salt, length):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def derive_key(password, salt):
    return base64.urlsafe_b64encode(derive_bytes(password, salt, 32))


def encrypt_bytes(data, password, algorithm="AES"):
    """Output layout: salt (16) + algorithm id (1) + encrypted body."""
    salt = os.urandom(16)
    header = salt + ALGORITHMS[algorithm]

    if algorithm == "Fernet":
        body = Fernet(derive_key(password, salt)).encrypt(data)

    elif algorithm == "AES":  # AES-256 in GCM mode (encrypts and detects tampering)
        nonce = os.urandom(12)
        cipher = AES.new(derive_bytes(password, salt, 32), AES.MODE_GCM, nonce=nonce)
        cipher.update(header)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        body = nonce + tag + ciphertext

    else:  # DES-CBC + HMAC-SHA256. DES is WEAK (56-bit key), for study only.
        material = derive_bytes(password, salt, 40)
        des_key, mac_key = material[:8], material[8:]
        iv = os.urandom(8)
        ciphertext = DES.new(des_key, DES.MODE_CBC, iv=iv).encrypt(pad(data, DES.block_size))
        tag = HMAC.new(mac_key, header + iv + ciphertext, SHA256).digest()
        body = iv + tag + ciphertext

    return header + body


def decrypt_bytes(blob, password):
    """Raises InvalidToken if the password is wrong or the data was changed."""
    header, salt, algo, body = blob[:17], blob[:16], blob[16:17], blob[17:]
    try:
        if algo == ALGORITHMS["Fernet"]:
            return Fernet(derive_key(password, salt)).decrypt(body)

        if algo == ALGORITHMS["AES"]:
            nonce, tag, ciphertext = body[:12], body[12:28], body[28:]
            cipher = AES.new(derive_bytes(password, salt, 32), AES.MODE_GCM, nonce=nonce)
            cipher.update(header)
            return cipher.decrypt_and_verify(ciphertext, tag)

        if algo == ALGORITHMS["DES"]:
            material = derive_bytes(password, salt, 40)
            des_key, mac_key = material[:8], material[8:]
            iv, tag, ciphertext = body[:8], body[8:40], body[40:]
            HMAC.new(mac_key, header + iv + ciphertext, SHA256).verify(tag)
            return unpad(DES.new(des_key, DES.MODE_CBC, iv=iv).decrypt(ciphertext), DES.block_size)
    except ValueError:
        raise InvalidToken
    raise InvalidToken


if __name__ == "__main__":
    message = b"This is a secret file."
    for name in ALGORITHMS:
        blob = encrypt_bytes(message, "Str0ng!Passw0rd", name)
        print(name, "-> encrypted size:", len(blob), "bytes")
        print("   correct password:", decrypt_bytes(blob, "Str0ng!Passw0rd"))
        try:
            decrypt_bytes(blob, "wrong")
        except InvalidToken:
            print("   wrong password : rejected")
