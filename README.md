# Login Intruder Capture

A Python security tool for Windows that detects failed login attempts, captures a webcam photo of the intruder, and emails it to the laptop owner.

## How It Works

Windows records every failed login as **Event ID 4625** in the Security log. This script watches for those events, takes a photo with the webcam, and sends you an email alert.

```
Wrong password → Event 4625 → Photo captured → Email sent
```

## Features

- Detects failed login attempts via Windows Event Log
- Captures intruder photo using OpenCV
- Sends Gmail alert with photo + timestamp + username
- Keeps your credentials safe (never committed to GitHub)

## Tech Stack

- **Python 3.9+**
- **pywin32** — reads Windows Event Log
- **OpenCV** — webcam capture
- **smtplib** — email notification

## Setup

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Enable Windows logon auditing

Run **as Administrator** in PowerShell:

```powershell
auditpol /set /subcategory:"Logon" /failure:enable
```

### 3. Create your config

```bash
copy config.example.py config.py
```

Open `config.py` and fill in:
- Your Gmail address
- Your **Gmail App Password** (generate one at https://myaccount.google.com/apppasswords)
- The email address where you want alerts sent

### 4. Run it

```bash
python main.py
```

Lock your screen (`Win+L`), type a wrong password, and wait up to 15 seconds. You'll get an email with a photo.

## Limitations

- **Windows only** — uses Windows Event Log
- **Occasional false positives** — Windows logs 4625 for services and RDP too
- **Camera can be busy** — if another app uses the webcam, capture fails but the email still sends

## Notes

- Use only on devices you own.
- `config.py` is in `.gitignore` — your Gmail password never goes to GitHub.

## License

MIT
