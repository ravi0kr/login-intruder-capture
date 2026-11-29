"""
Login Intruder Capture
Detects failed Windows login attempts, captures a webcam photo,
and emails it to you via Gmail.
"""

import smtplib
import time
import logging
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.image import MIMEImage
from pathlib import Path

import cv2
import win32evtlog
import config

# ---------- Logging ----------
logging.basicConfig(
    filename="intruder.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)


def get_failed_logons(lookback_seconds=30):
    """Read Event ID 4625 (failed logon) from Windows Security log."""
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    hand = win32evtlog.OpenEventLog("localhost", "Security")
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=lookback_seconds)
    found = []

    try:
        while True:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if not events:
                break
            for ev in events:
                if (ev.EventID & 0xFFFF) != 4625:
                    continue
                evt_time = ev.TimeGenerated.replace(tzinfo=timezone.utc)
                if evt_time < cutoff:
                    return found

                strings = ev.StringInserts or []
                username = strings[5] if len(strings) > 5 and strings[5] else "UNKNOWN"
                found.append({"time": evt_time.astimezone(), "user": username})
    finally:
        win32evtlog.CloseEventLog(hand)

    return found


def capture_photo(path="intruder.jpg"):
    """Take a photo with the webcam."""
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        log.error("Cannot open camera.")
        return None

    try:
        time.sleep(1.5)  # warm up
        for _ in range(3):
            cap.read()  # discard frames
        ok, frame = cap.read()
        if ok and frame is not None:
            cv2.imwrite(path, frame)
            log.info("Photo saved: %s", path)
            return path
        log.error("Empty frame.")
        return None
    finally:
        cap.release()


def send_email(photo_path, events):
    """Send the alert email with the photo attached."""
    msg = MIMEMultipart()
    msg["From"] = config.GMAIL_ADDRESS
    msg["To"] = config.ALERT_RECIPIENT
    msg["Subject"] = "Login Intrusion Alert"

    lines = ["A failed login attempt was detected on your laptop.", ""]
    for e in events:
        lines.append(f"Time: {e['time'].strftime('%Y-%m-%d %H:%M:%S')} | User: {e['user']}")
    msg.attach(MIMEText("\n".join(lines), "plain"))

    if photo_path and Path(photo_path).exists():
        with open(photo_path, "rb") as f:
            img = MIMEImage(f.read(), name="intruder.jpg")
        msg.attach(img)

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
            server.login(config.GMAIL_ADDRESS, config.GMAIL_APP_PASSWORD)
            server.send_message(msg)
        log.info("Email sent to %s", config.ALERT_RECIPIENT)
        return True
    except Exception as e:
        log.error("Email failed: %s", e)
        return False


def run_once():
    """One detection cycle."""
    try:
        events = get_failed_logons()
    except Exception as e:
        log.error("Cannot read Security log: %s", e)
        return

    if not events:
        log.info("No failed logons.")
        return

    log.info("Detected %d failed logon(s).", len(events))
    photo = capture_photo()
    send_email(photo, events)


if __name__ == "__main__":
    print("Login Intruder Capture is running. Press Ctrl+C to stop.")
    while True:
        run_once()
        time.sleep(15)
