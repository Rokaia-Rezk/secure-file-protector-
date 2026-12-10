"""Same email and password checks as the desktop program."""
import re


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
