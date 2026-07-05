"""
DecodeLabs Industrial Training Kit — Batch 2026
Project 1: Password Strength Checker

Goal:
    Evaluate a password and classify it as WEAK, MEDIUM, or STRONG
    based on length and character variety (numbers, symbols, uppercase).

Key Skills demonstrated:
    - String handling
    - Conditional logic
    - Security basics (entropy awareness, common-password blocklist)
"""

import string

# A tiny sample of the kind of list you'd expand with a real
# "leaked passwords" dataset (e.g. from Have I Been Pwned) — see
# the bonus idea in the training kit's conclusion.
COMMON_WEAK_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "password1", "admin", "letmein", "welcome", "iloveyou",
}

MIN_LENGTH = 8
IDEAL_LENGTH = 12  # rewarded as a bonus point toward "strong"


def check_password_strength(password: str) -> dict:
    """
    Analyze a password and return a dict with the breakdown and
    final verdict: 'Weak', 'Medium', or 'Strong'.
    """
    result = {
        "password": password,
        "length": len(password),
        "has_upper": False,
        "has_lower": False,
        "has_digit": False,
        "has_symbol": False,
        "is_common": False,
        "verdict": "",
        "feedback": [],
    }

    # --- Immediate fail conditions -----------------------------------
    if len(password) < MIN_LENGTH:
        result["verdict"] = "Weak"
        result["feedback"].append(
            f"Too short — must be at least {MIN_LENGTH} characters "
            f"(exponential brute-force risk below this threshold)."
        )
        return result

    if password.lower() in COMMON_WEAK_PASSWORDS:
        result["is_common"] = True
        result["verdict"] = "Weak"
        result["feedback"].append("This password appears on a known common/leaked password list.")
        return result

    # --- Pythonic character-variety checks (fast, C-optimized) -------
    result["has_upper"] = any(char.isupper() for char in password)
    result["has_lower"] = any(char.islower() for char in password)
    result["has_digit"] = any(char.isdigit() for char in password)
    result["has_symbol"] = any(char in string.punctuation for char in password)

    # --- Scoring -------------------------------------------------------
    score = 0
    score += 1 if len(password) >= MIN_LENGTH else 0
    score += 1 if len(password) >= IDEAL_LENGTH else 0
    score += 1 if result["has_upper"] else 0
    score += 1 if result["has_lower"] else 0
    score += 1 if result["has_digit"] else 0
    score += 1 if result["has_symbol"] else 0

    # --- Verdict (weak / medium / strong) -------------------------
    if score <= 2:
        result["verdict"] = "Weak"
    elif score <= 4:
        result["verdict"] = "Medium"
    else:
        result["verdict"] = "Strong"

    # --- Human-readable feedback ------------------------------------
    if not result["has_upper"]:
        result["feedback"].append("Add at least one uppercase letter (A-Z).")
    if not result["has_lower"]:
        result["feedback"].append("Add at least one lowercase letter (a-z).")
    if not result["has_digit"]:
        result["feedback"].append("Add at least one number (0-9).")
    if not result["has_symbol"]:
        result["feedback"].append("Add at least one symbol (e.g. ! @ # $ %).")
    if len(password) < IDEAL_LENGTH:
        result["feedback"].append(f"Consider using {IDEAL_LENGTH}+ characters for stronger entropy.")
    if not result["feedback"]:
        result["feedback"].append("Great job — this password meets all core criteria!")

    return result


def display_result(result: dict) -> None:
    """Pretty-print the analysis to the console."""
    bar = {"Weak": "🔴 WEAK", "Medium": "🟠 MEDIUM", "Strong": "🟢 STRONG"}

    print("\n" + "=" * 50)
    print(f"Password : {'*' * len(result['password'])}")
    print(f"Length   : {result['length']} characters")
    print(f"Verdict  : {bar[result['verdict']]}")
    print("-" * 50)
    print("Checks:")
    print(f"  Uppercase letter : {'✔' if result['has_upper'] else '✘'}")
    print(f"  Lowercase letter : {'✔' if result['has_lower'] else '✘'}")
    print(f"  Digit            : {'✔' if result['has_digit'] else '✘'}")
    print(f"  Symbol           : {'✔' if result['has_symbol'] else '✘'}")
    print(f"  On common list   : {'✔ (bad!)' if result['is_common'] else '✘ (good)'}")
    print("-" * 50)
    print("Feedback:")
    for tip in result["feedback"]:
        print(f"  • {tip}")
    print("=" * 50)


def main():
    print("🔐 DecodeLabs Password Strength Checker 🔐")
    print("Type 'quit' to exit.\n")

    while True:
        pwd = input("Enter a password to check: ")
        if pwd.lower() == "quit":
            print("Goodbye, Analyst. Stay secure!")
            break
        if pwd == "":
            print("Please enter a non-empty password.\n")
            continue

        result = check_password_strength(pwd)
        display_result(result)
        print()


if __name__ == "__main__":
    main()
