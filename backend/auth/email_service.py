import json
import os
import secrets
import smtplib
import urllib.request
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText


def generate_6_digit_otp() -> str:
    """Cryptographically secure 6-digit numeric OTP generate karta hai."""
    return str(secrets.randbelow(900000) + 100000)


def _build_otp_html(otp_code: str) -> str:
    return f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;background:#090e17;color:#f1f5f9;padding:24px;border-radius:10px;border:1px solid #1e293b;max-width:480px;">
      <h2 style="color:#38bdf8;margin:0 0 8px 0;">CYBERTWIN-X // ZERO-TRUST AUTH</h2>
      <p style="color:#94a3b8;font-size:14px;margin:0 0 18px 0;">Use the one-time verification code below to complete Stage-2 SOC login:</p>
      <div style="background:#0f172a;border:1px solid #38bdf8;border-radius:8px;padding:14px;text-align:center;font-size:28px;font-weight:700;letter-spacing:6px;color:#38bdf8;">
        {otp_code}
      </div>
      <p style="color:#64748b;font-size:12px;margin:16px 0 0 0;">Valid for 5 minutes. Do not share this security code with anyone.</p>
    </div>
    """


def send_otp_email(*args, **kwargs) -> bool:
    to_email = (
        kwargs.get("to_email")
        or kwargs.get("email")
        or kwargs.get("recipient")
        or kwargs.get("recipient_email")
        or (args[0] if len(args) > 0 else "")
    )
    otp_code = None
    for k in ("otp_code", "otp", "code", "verification_code", "pin", "token"):
        val = kwargs.get(k)
        if val is not None and not isinstance(val, bool) and str(val).strip():
            otp_code = str(val).strip()
            break
    if not otp_code:
        for arg in args[1:]:
            if arg is not None and not isinstance(arg, bool) and str(arg).strip().isdigit():
                otp_code = str(arg).strip()
                break
    if not otp_code:
        for arg in args[1:]:
            if arg is not None and not isinstance(arg, bool) and str(arg).strip():
                otp_code = str(arg).strip()
                break
    if not otp_code:
        otp_code = generate_6_digit_otp()
    subject = kwargs.get("subject") or (args[2] if len(args) > 2 else "CyberTwin-X Zero-Trust OTP Code")

    webhook_url = (os.getenv("GMAIL_WEBHOOK_URL") or "").strip().strip('"').strip("'")
    sender = (os.getenv("GMAIL_SENDER") or "").strip()
    app_pass = (os.getenv("GMAIL_APP_PASSWORD") or "").replace(" ", "").strip()
    html_body = _build_otp_html(str(otp_code))

    # 1. HTTPS Relay (Works on Render Cloud via Port 443)
    if webhook_url:
        try:
            payload = json.dumps({
                "to": str(to_email),
                "otp": str(otp_code),
                "subject": str(subject),
                "html": html_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                if '"ok":true' in body.replace(" ", "").lower():
                    print(f"[OTP HTTPS Relay] SUCCESS -> {to_email}")
                    return True
                print(f"[OTP HTTPS Relay] Unexpected response: {body[:200]}")
        except Exception as exc:
            print(f"[OTP HTTPS Relay Error] {exc}")

    # 2. Local SMTP Fallback (Works on localhost)
    if sender and app_pass:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = str(subject)
            msg["From"] = f"CyberTwin-X SOC <{sender}>"
            msg["To"] = str(to_email)
            msg.attach(MIMEText(f"Your CyberTwin-X OTP code is: {otp_code}", "plain"))
            msg.attach(MIMEText(html_body, "html"))

            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=6) as server:
                server.login(sender, app_pass)
                server.sendmail(sender, [str(to_email)], msg.as_string())
            print(f"[OTP SMTP] SUCCESS -> {to_email}")
            return True
        except Exception as exc:
            print(f"[OTP SMTP Blocked/Failed] {exc}")

    print(f"[OTP Console Fallback] Target={to_email} | OTP={otp_code}")
    return False


def send_otp(*args, **kwargs) -> bool:
    return send_otp_email(*args, **kwargs)


def send_email(*args, **kwargs) -> bool:
    return send_otp_email(*args, **kwargs)
