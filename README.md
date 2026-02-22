# ⚡ Phish Shield — Email Phishing Detector

A desktop phishing detector with a modern UI built with CustomTkinter.
Fully offline. No ML model training required.

## Setup

```bash
pip install customtkinter mail-parser scikit-learn beautifulsoup4
python app.py
```

## Features

- **Risk Score Meter** — animated 0–100% risk gauge
- **Header Analysis** — DKIM, SPF, Reply-To mismatch, display name spoofing
- **Subject Analysis** — urgency keywords, ALL CAPS, suspicious Re:/Fwd:
- **Body Analysis** — credential harvesting, misleading links, dangerous attachments
- **URL Scanner** — IP-based URLs, suspicious TLDs, shorteners, phishing keywords
- **Brand Spoofing Detection** — PayPal, Amazon, Apple, Google, banks, etc.

## Detection Layers

| Layer | What it checks | Max score contribution |
|---|---|---|
| Headers | DKIM/SPF missing, Reply-To mismatch | +45 |
| Subject | Urgency words, ALL CAPS | +29 |
| Body | Password requests, misleading links, attachments | +70 |
| URLs | IP hosts, bad TLDs, shorteners | +30 |
| Spoofing | Brand name in content vs sender domain | +15 |

## Risk Levels

| Score | Level |
|---|---|
| 0–29 | 🟢 LOW |
| 30–59 | 🟡 MEDIUM |
| 60–79 | 🔴 HIGH |
| 80–100 | 🚨 CRITICAL |

## Testing

Load `sample_phishing.eml` using the "Load .eml" button to see a CRITICAL detection example.

## Project Structure

## Screenshot
![alt text](image.png)

```
phishing_detector/
├── app.py              # UI (CustomTkinter)
├── email_analyzer.py   # Detection engine
├── sample_phishing.eml # Test email
└── README.md
```
