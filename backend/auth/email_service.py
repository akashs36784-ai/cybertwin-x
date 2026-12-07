import os, random, smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from dotenv import load_dotenv

load_dotenv()
GMAIL_SENDER = os.getenv("GMAIL_SENDER", "")
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD", "")

def generate_6_digit_otp() -> str:
    return f"{random.randint(100000, 999999)}"

def send_otp_email(recipient_email: str, otp_code: str, purpose: str = "login") -> bool:
    if not GMAIL_SENDER or not GMAIL_APP_PASSWORD or "xxxx" in GMAIL_APP_PASSWORD:
        print(f"\n[CYBERTWIN-X OTP CONSOLE] To: {recipient_email} | Purpose: {purpose} | OTP: {otp_code}\n")
        return True
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "CyberTwin-X | 6-Digit Verification OTP"
        msg["From"] = GMAIL_SENDER
        msg["To"] = recipient_email
        html = f"<h3>CyberTwin-X Verification</h3><p>Your 6-digit OTP is: <b>{otp_code}</b> (Valid for 5 mins)</p>"
        msg.attach(MIMEText(html, "html"))
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(GMAIL_SENDER, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_SENDER, recipient_email, msg.as_string())
        return True
    except Exception as e:
        print(f"[EMAIL ERROR] {e} | Fallback OTP for {recipient_email}: {otp_code}")
        return False
