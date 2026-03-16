from flask import Flask, render_template, request, jsonify
import hashlib
import requests
import re
import string
import random
import math

app = Flask(__name__)

# ──────────────────────────────────────────────
#  1. PASSWORD STRENGTH
# ──────────────────────────────────────────────
def check_strength(password):
    score = 0
    feedback = []
    details = []

    # Length scoring
    if len(password) >= 16:
        score += 3
        details.append({"label": "Length (16+)", "ok": True})
    elif len(password) >= 12:
        score += 2
        details.append({"label": "Length (12+)", "ok": True})
    elif len(password) >= 8:
        score += 1
        details.append({"label": "Length (8+)", "ok": True})
    else:
        feedback.append("At least 8 characters required")
        details.append({"label": "Length", "ok": False})

    # Uppercase + lowercase
    if re.search(r'[A-Z]', password) and re.search(r'[a-z]', password):
        score += 1
        details.append({"label": "Mixed Case", "ok": True})
    else:
        feedback.append("Mix uppercase & lowercase letters")
        details.append({"label": "Mixed Case", "ok": False})

    # Digits
    if re.search(r'\d', password):
        score += 1
        details.append({"label": "Numbers", "ok": True})
    else:
        feedback.append("Add at least one number")
        details.append({"label": "Numbers", "ok": False})

    # Special characters (expanded set)
    if re.search(r'[@$!%*?&#^()_+\-=\[\]{}|;:,.<>?~]', password):
        score += 2
        details.append({"label": "Special Chars", "ok": True})
    else:
        feedback.append("Add special characters (!@#$...)")
        details.append({"label": "Special Chars", "ok": False})

    # Penalize repeating characters
    if re.search(r'(.)\1{2,}', password):
        score -= 1
        feedback.append("Avoid repeated characters (aaa, 111)")

    # Penalize sequential patterns
    sequences = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop', 'asdfghjkl']
    for seq in sequences:
        for i in range(len(seq) - 2):
            if seq[i:i+3] in password.lower():
                score -= 1
                feedback.append("Avoid sequential patterns (abc, 123)")
                break

    # Common passwords check (basic list)
    common = ['password', '123456', 'qwerty', 'admin', 'letmein', 'welcome', 'monkey', 'dragon']
    if password.lower() in common or any(c in password.lower() for c in common):
        score = 0
        feedback.append("This is a commonly used password!")

    score = max(0, score)

    if score >= 6:
        level = "Strong"
        color = "strong"
    elif score >= 4:
        level = "Moderate"
        color = "moderate"
    elif score >= 2:
        level = "Weak"
        color = "weak"
    else:
        level = "Very Weak"
        color = "very-weak"

    return {
        "level": level,
        "color": color,
        "score": score,
        "max_score": 7,
        "percent": min(100, int((score / 7) * 100)),
        "feedback": list(dict.fromkeys(feedback)),  # deduplicate
        "details": details
    }


# ──────────────────────────────────────────────
#  2. ENTROPY CALCULATOR
# ──────────────────────────────────────────────
def calculate_entropy(password):
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'\d', password): charset += 10
    if re.search(r'[@$!%*?&#^()_+\-=\[\]{}|;:,.<>?~]', password): charset += 32

    if charset == 0 or len(password) == 0:
        return {"bits": 0, "label": "No entropy", "color": "very-weak"}

    bits = round(len(password) * math.log2(charset), 1)

    if bits >= 80:
        label, color = "Excellent", "strong"
    elif bits >= 60:
        label, color = "Good", "moderate"
    elif bits >= 40:
        label, color = "Fair", "weak"
    else:
        label, color = "Poor", "very-weak"

    return {"bits": bits, "label": label, "color": color}


# ──────────────────────────────────────────────
#  3. BREACH CHECK (HIBP API)
# ──────────────────────────────────────────────
def check_breach(password):
    try:
        sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        response = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"},
            timeout=5
        )
        if response.status_code != 200:
            return {"status": "error", "message": "Could not reach breach database"}

        for line in response.text.splitlines():
            h, count = line.split(':')
            if h == suffix:
                return {
                    "status": "breached",
                    "count": int(count),
                    "message": f"Found in {int(count):,} data breaches!"
                }
        return {"status": "safe", "message": "Not found in any known breaches"}
    except requests.exceptions.Timeout:
        return {"status": "error", "message": "Request timed out"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


# ──────────────────────────────────────────────
#  4. STRONG PASSWORD GENERATOR (5 suggestions)
# ──────────────────────────────────────────────
def generate_passwords(count=5, length=16):
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    special = "@$!%*?&#^_+"
    all_chars = upper + lower + digits + special

    passwords = []
    for _ in range(count):
        while True:
            pwd = (
                [random.choice(upper)] +
                [random.choice(lower)] +
                [random.choice(digits)] +
                [random.choice(special)] +
                random.choices(all_chars, k=length - 4)
            )
            random.shuffle(pwd)
            result = ''.join(pwd)
            if result not in passwords:
                passwords.append(result)
                break
    return passwords


# ──────────────────────────────────────────────
#  5. PASSPHRASE GENERATOR
# ──────────────────────────────────────────────
WORDLIST = [
    "amber", "blade", "cloud", "delta", "eagle", "frost", "ghost",
    "hunter", "iron", "jaguar", "knight", "lunar", "matrix", "nova",
    "orbit", "phantom", "quartz", "raven", "storm", "titan", "ultra",
    "viper", "wolf", "xenon", "yonder", "zenith", "alpha", "bravo",
    "cipher", "dragon", "echo", "falcon", "glacier", "horizon", "inferno",
    "justice", "karma", "lance", "meteor", "nebula", "omega", "pulse",
    "quantum", "rocket", "shadow", "turbo", "unity", "vector", "whisper",
]

def generate_passphrases(count=3):
    phrases = []
    for _ in range(count):
        words = random.sample(WORDLIST, 4)
        number = random.randint(10, 99)
        special = random.choice("@#!$")
        phrase = "-".join(w.capitalize() for w in words) + f"{number}{special}"
        phrases.append(phrase)
    return phrases


# ──────────────────────────────────────────────
#  ROUTES
# ──────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "No password provided"}), 400

    strength = check_strength(password)
    entropy = calculate_entropy(password)
    breach = check_breach(password)

    return jsonify({
        "strength": strength,
        "entropy": entropy,
        "breach": breach,
    })


@app.route("/api/generate", methods=["GET"])
def generate():
    passwords = generate_passwords(5)
    passphrases = generate_passphrases(3)
    return jsonify({
        "passwords": passwords,
        "passphrases": passphrases
    })


if __name__ == "__main__":
    app.run(debug=True)
