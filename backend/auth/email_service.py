import json
import os
import secrets
import smtplib
import urllib.request
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText


def generate_6_digit_otp() -> str:
    return str(secrets.randbelow(900000) + 100000)


def _build_otp_html(otp_code: str, title: str = "ZERO-TRUST AUTH") -> str:
    return f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;background:#090e17;color:#f1f5f9;padding:24px;border-radius:10px;border:1px solid #1e293b;max-width:480px;">
      <h2 style="color:#38bdf8;margin:0 0 8px 0;">CYBERTWIN-X // {title}</h2>
      <p style="color:#94a3b8;font-size:14px;margin:0 0 18px 0;">Your one-time security verification code is:</p>
      <div style="background:#0f172a;border:1px solid #38bdf8;border-radius:8px;padding:14px;text-align:center;font-size:28px;font-weight:700;letter-spacing:6px;color:#38bdf8;">
        {otp_code}
      </div>
      <p style="color:#64748b;font-size:12px;margin:16px 0 0 0;">Valid for 5 minutes. Do not share this code with anyone.</p>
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

    subject = kwargs.get("subject") or "CyberTwin-X Security Verification Code"
    webhook_url = (os.getenv("GMAIL_WEBHOOK_URL") or "").strip().strip('"').strip("'")
    sender = (os.getenv("GMAIL_SENDER") or "").strip()
    app_pass = (os.getenv("GMAIL_APP_PASSWORD") or "").replace(" ", "").strip()
    html_body = _build_otp_html(str(otp_code))

    # 1. HTTPS Relay (Port 443 - Works on Render)
    if webhook_url and to_email:
        try:
            payload = json.dumps({
                "to": str(to_email).strip(),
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
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                if '"ok":true' in body.replace(" ", "").lower():
                    print(f"[OTP HTTPS Relay] SUCCESS -> {to_email}")
                    return True
                print(f"[OTP HTTPS Relay] Unexpected response: {body[:200]}")
        except Exception as exc:
            print(f"[OTP HTTPS Relay Error] {exc}")

    # 2. Fast Local SMTP Fallback (3s timeout so UI never hangs)
    if sender and app_pass and to_email:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = str(subject)
            msg["From"] = f"CyberTwin-X SOC <{sender}>"
            msg["To"] = str(to_email).strip()
            msg.attach(MIMEText(f"Your CyberTwin-X verification code is: {otp_code}", "plain"))
            msg.attach(MIMEText(html_body, "html"))

            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=3) as server:
                server.login(sender, app_pass)
                server.sendmail(sender, [str(to_email).strip()], msg.as_string())
            print(f"[OTP SMTP] SUCCESS -> {to_email}")
            return True
        except Exception as exc:
            print(f"[OTP SMTP Blocked/Timeout] {exc}")

    print(f"[OTP Console Fallback] Target={to_email} | OTP={otp_code}")
    return False


def send_otp(*args, **kwargs) -> bool:
    return send_otp_email(*args, **kwargs)


def send_email(*args, **kwargs) -> bool:
    return send_otp_email(*args, **kwargs)
