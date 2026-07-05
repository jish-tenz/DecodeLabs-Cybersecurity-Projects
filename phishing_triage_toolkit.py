"""
DecodeLabs Industrial Training Kit — Batch 2026
Project 3: Phishing Awareness Analysis

Goal:
    Analyze sample emails/messages to identify phishing attempts —
    flag suspicious links/keywords, list red flags, and explain why
    a message is unsafe.

Key Skills demonstrated:
    - Threat analysis & pattern recognition
    - Awareness of real-world phishing tactics (per the training kit:
      display-name spoofing, urgency/authority triggers, lookalike
      domains, dangerous attachments, credential-harvesting links)
    - The "Pause, Verify, Report" triage mandate, implemented as a
      Safe / Suspicious / Malicious decision tree (see page 24)

Deliverable:
    A reusable triage checklist + decision engine, demonstrated
    against sample messages modeled on the kit's own examples
    (BEC "lost wallet", fake IT password reset, fake SaaS billing
    alert, and one clean/legitimate email as a control case).
"""

import re
from dataclasses import dataclass, field


# ---------------------------------------------------------------------
# RED FLAG DEFINITIONS
# (Each check maps to a red flag from the training kit's slides.)
# ---------------------------------------------------------------------

URGENCY_KEYWORDS = [
    "urgent", "immediately", "act now", "verify your account",
    "account will be locked", "suspended", "expires in", "final notice",
    "act fast", "limited time", "strictly confidential", "do not discuss",
    "bypass standard procedure", "wire transfer", "payment overdue",
    "click here", "confirm asap",
]

AUTHORITY_KEYWORDS = [
    "ceo", "director", "hr", "human resources", "it security",
    "law enforcement", "government", "executive", "microsoft support",
    "bank", "government agency",
]

CREDENTIAL_REQUEST_KEYWORDS = [
    "password", "mfa code", "one-time code", "otp", "ssn",
    "social security", "credit card", "billing information",
    "sign in", "login", "username or password", "update billing",
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".zip", ".gq", ".tk", ".cn", ".ru"]

DANGEROUS_ATTACHMENT_EXTENSIONS = [".iso", ".js", ".scr", ".exe", ".bat", ".vbs", ".hta"]

URL_REGEX = re.compile(r'(https?://[^\s<>"\']+|www\.[^\s<>"\']+)', re.IGNORECASE)
IP_URL_REGEX = re.compile(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')


@dataclass
class Email:
    sender_display_name: str
    sender_address: str
    subject: str
    body: str
    attachments: list = field(default_factory=list)
    known_domain: str = ""  # the domain this sender *should* belong to, if known


@dataclass
class TriageResult:
    red_flags: list
    verdict: str  # "Safe", "Suspicious", or "Malicious"
    action: str
    explanation: str


# ---------------------------------------------------------------------
# CORE ANALYSIS ENGINE
# ---------------------------------------------------------------------
def extract_domain(address: str) -> str:
    match = re.search(r'@([\w.-]+)', address)
    return match.group(1).lower() if match else ""


def analyze_email(email: Email) -> TriageResult:
    flags = []
    text = f"{email.subject}\n{email.body}".lower()
    sender_domain = extract_domain(email.sender_address)

    # --- Red Flag 1: Sender / Display-name mismatch -------------------
    if email.known_domain and sender_domain and email.known_domain.lower() not in sender_domain:
        flags.append(
            f"Sender-domain mismatch: display name suggests '{email.sender_display_name}' "
            f"but the address routes through '{sender_domain}', not the expected "
            f"'{email.known_domain}'."
        )

    # A common trick: friendly name looks internal/trustworthy but the
    # domain is a public webmail provider.
    public_webmail = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com"]
    if sender_domain in public_webmail and any(
        title in email.sender_display_name.lower()
        for title in ["ceo", "director", "support", "it ", "hr", "admin"]
    ):
        flags.append(
            f"Display-name spoofing: sender claims an official role "
            f"('{email.sender_display_name}') but uses a free public "
            f"email domain ({sender_domain})."
        )

    # --- Red Flag 2: Lookalike / suspicious domains --------------------
    if any(sender_domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        flags.append(f"Sender domain uses an unusual/high-risk TLD: {sender_domain}")

    if email.known_domain and sender_domain:
        # crude typosquat check: domain looks similar but isn't identical
        if sender_domain != email.known_domain and email.known_domain.split(".")[0] in sender_domain:
            flags.append(
                f"Possible typosquatting/subdomain trap: '{sender_domain}' resembles "
                f"'{email.known_domain}' but is not an exact match."
            )

    # --- Red Flag 3: Urgency / fear / authority triggers ---------------
    # Use word-boundary matching so "non-urgent" doesn't false-positive on "urgent"
    def word_present(keyword: str, haystack: str) -> bool:
        return re.search(r'(?<![a-z-])' + re.escape(keyword) + r'(?![a-z])', haystack) is not None

    matched_urgency = [kw for kw in URGENCY_KEYWORDS if word_present(kw, text)]
    if matched_urgency:
        flags.append(
            "Urgency/pressure language detected (cognitive trigger designed to "
            f"bypass logical verification): {', '.join(matched_urgency)}"
        )

    matched_authority = [kw for kw in AUTHORITY_KEYWORDS if kw in text]
    if matched_authority:
        flags.append(
            f"Authority impersonation cues: references to {', '.join(set(matched_authority))}"
        )

    # --- Red Flag 4: Requests for credentials / sensitive info ---------
    matched_cred = [kw for kw in CREDENTIAL_REQUEST_KEYWORDS if kw in text]
    if matched_cred:
        flags.append(
            f"Requests sensitive info or credentials over email/message: {', '.join(matched_cred)}"
        )

    # --- Red Flag 5: Suspicious links -----------------------------------
    urls = URL_REGEX.findall(email.body)
    for url in urls:
        if IP_URL_REGEX.match(url):
            flags.append(f"Link uses a raw IP address instead of a domain: {url}")
        elif any(tld in url.lower() for tld in SUSPICIOUS_TLDS):
            flags.append(f"Link points to a high-risk TLD: {url}")
        elif email.known_domain and email.known_domain not in url.lower():
            # Not necessarily malicious, but worth flagging for manual review
            flags.append(f"Link domain does not match the organization's known domain: {url}")

    # --- Red Flag 6: Dangerous attachments -------------------------------
    for attachment in email.attachments:
        if any(attachment.lower().endswith(ext) for ext in DANGEROUS_ATTACHMENT_EXTENSIONS):
            flags.append(f"Dangerous attachment type: {attachment}")

    # --- Verdict / Decision Tree (Safe -> Close, Suspicious -> Warn,
    #     Malicious -> Block & Escalate) ------------------------------
    high_severity_signals = sum([
        any("dangerous attachment" in f.lower() for f in flags),
        any("credentials" in f.lower() for f in flags),
        any("ip address" in f.lower() for f in flags),
        any("spoofing" in f.lower() or "sender-domain mismatch" in f.lower() for f in flags),
        any("high-risk tld" in f.lower() for f in flags),
    ])

    if not flags:
        verdict, action = "Safe", "Close (no action needed)"
    elif high_severity_signals >= 2 or len(flags) >= 5:
        verdict, action = "Malicious", "Block domain/sender & escalate to security team"
    else:
        verdict, action = "Suspicious", "Warn user — do not click/reply; verify via a separate channel"

    explanation = (
        f"This message triggered {len(flags)} red flag(s). "
        f"Per the Pause-Verify-Report rule: stop interacting with the message, "
        f"confirm any request through a known, separate channel (e.g. a phone call "
        f"to a verified number), and report it through official channels rather than "
        f"just deleting it."
        if flags else
        "No red flags detected against this checklist. Still apply general caution — "
        "this tool supports human judgment, it doesn't replace it."
    )

    return TriageResult(red_flags=flags, verdict=verdict, action=action, explanation=explanation)


def display_result(email: Email, result: TriageResult) -> None:
    icon = {"Safe": "🟢", "Suspicious": "🟠", "Malicious": "🔴"}[result.verdict]
    print("\n" + "=" * 65)
    print(f"FROM    : {email.sender_display_name} <{email.sender_address}>")
    print(f"SUBJECT : {email.subject}")
    print("-" * 65)
    print(f"VERDICT : {icon} {result.verdict.upper()}")
    print(f"ACTION  : {result.action}")
    print("-" * 65)
    if result.red_flags:
        print(f"Red Flags Found ({len(result.red_flags)}):")
        for i, flag in enumerate(result.red_flags, 1):
            print(f"  {i}. {flag}")
    else:
        print("Red Flags Found: none")
    print("-" * 65)
    print(f"Explanation: {result.explanation}")
    print("=" * 65)


# ---------------------------------------------------------------------
# SAMPLE MESSAGES
# (Modeled on the scenarios named explicitly in the training kit:
#  BEC "lost wallet", fake IT password reset, fake SaaS billing alert,
#  plus one legitimate control email.)
# ---------------------------------------------------------------------
SAMPLE_EMAILS = [
    Email(
        sender_display_name="CEO",
        sender_address="ceo.urgent@executive-update.com",
        subject="IMMEDIATE ACTION REQUIRED: Transfer Authorization",
        body=(
            "URGENT: Process the attached wire transfer instruction immediately. "
            "This is critical and must remain strictly confidential. "
            "Do not discuss with anyone. Bypass standard procedure. Thank you."
        ),
        attachments=["wire_instructions.iso"],
        known_domain="decodelabs.tech",
    ),
    Email(
        sender_display_name="IT Security",
        sender_address="support@logins-updates.com",
        subject="FW: Urgent Your Account Security Alert",
        body=(
            "Your password expires in 24 hrs. Click here to verify your account "
            "and sign in immediately to avoid suspension: http://192.168.5.14/reset"
        ),
        attachments=["Security_Update_2024.scr"],
        known_domain="decodelabs.tech",
    ),
    Email(
        sender_display_name="ChatGPT Billing",
        sender_address="billing@chatgpt-payments.top",
        subject="Urgent: ChatGPT Payment Failure",
        body=(
            "Your subscription payment failed. Please update your billing information "
            "immediately to avoid service interruption: https://chatgpt-payments.top/update-billing"
        ),
        attachments=[],
        known_domain="openai.com",
    ),
    Email(
        sender_display_name="Sarah Lee",
        sender_address="sarah.lee@decodelabs.tech",
        subject="Q3 Project Status Update - Non-Urgent",
        body=(
            "Hi team, please review the attached project status for Q3 at your "
            "earliest convenience. No immediate action is required. Thanks, Sarah."
        ),
        attachments=["Q3_Status.pdf"],
        known_domain="decodelabs.tech",
    ),
]


def main():
    print("🎣 DecodeLabs Phishing Triage Toolkit 🎣")
    print("Analyzing sample messages against the Red Flag checklist...\n")

    for email in SAMPLE_EMAILS:
        result = analyze_email(email)
        display_result(email, result)

    print("\nWant to test your own message? Choose 'y' to enter one, or press Enter to exit.")
    if input("> ").strip().lower() == "y":
        display_name = input("Sender display name: ")
        address = input("Sender email address: ")
        subject = input("Subject: ")
        body = input("Body text: ")
        attach_input = input("Attachments (comma-separated, or leave blank): ")
        known_domain = input("Expected/known organization domain (optional): ")

        custom_email = Email(
            sender_display_name=display_name,
            sender_address=address,
            subject=subject,
            body=body,
            attachments=[a.strip() for a in attach_input.split(",") if a.strip()],
            known_domain=known_domain,
        )
        result = analyze_email(custom_email)
        display_result(custom_email, result)


if __name__ == "__main__":
    main()
