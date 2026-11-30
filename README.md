# QRShield – Malicious QR Code Detector

QRShield is a small cybersecurity web application that decodes a QR code, checks the link inside it for common phishing and malware warning signs, and shows a risk score **before** the user opens the link.
It was built as a B.Tech (AI & ML) mini project to demonstrate how "quishing" (QR code phishing) can be spotted with simple, explainable rules.
> **Note:** QRShield gives a risk estimate, not a guarantee. A result of "Safe Indicators Detected" only means no suspicious patterns were found. It never means a link is 100% safe.
---
## Features
- Scan QR codes with a laptop or phone camera
- Upload a QR code image (PNG, JPG, etc.) or drag and drop it
- Enter a URL manually for quick testing
- Local URL analysis with 15+ checks (no external service needed)
- Risk score from 0 to 100 with a clear status
- Plain-English reasons and safety recommendations for every result
- Scan history with date, time, status, score and source
- Clear history option
- Dark navy and cyan cybersecurity-themed, responsive interface
- Optional VirusTotal check (the API key stays on the server)
## Result Levels
| Score | Status | Meaning |
|---|---|---|
| 0 – 24 | Safe Indicators Detected | No strong warning signs (still not a guarantee) |
| 25 – 59 | Suspicious URL | Several warning signs, be careful |
| 60 – 100 | High Risk URL | Strong signs of phishing or malware, do not open |
## Tech Stack
| Part | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| QR decoding | [jsQR](https://github.com/cozmo/jsQR) (runs in the browser) |
| Backend | Python, Flask |
| Database | SQLite (created automatically) |
| Optional | VirusTotal API |
## Project Structure
```
QRShield/
├── app.py                 # Flask server and API routes
├── analyzer.py            # URL analysis rules and risk scoring
├── requirements.txt       # Python dependencies
├── templates/
│   ├── base.html          # Shared layout (navbar, footer)
│   ├── index.html         # Home page
│   ├── scan.html          # Scanner page
│   └── history.html       # History page
└── static/
    ├── css/style.css      # Styling
    └── js/
        ├── scan.js        # Camera, upload and result display
        └── history.js     # Loads and clears history
```
## How It Works
1. The user scans a QR code (camera or image) on the Scanner page.
2. JavaScript decodes it with jsQR and gets the text inside.
3. The text is sent to the Flask route `POST /api/analyze`.
4. `analyzer.py` runs all checks, adds up risk points and builds the reasons and recommendations.
5. The scan is saved in SQLite and the result is returned to the browser.
6. The History page reads saved scans from `GET /api/history`.
## What Is Checked
| Check | Points |
|---|---|
| Dangerous scheme (javascript:, data:, file: ...) | 60 |
| IP address instead of a domain name | 30 |
| URL shortener (bit.ly, tinyurl.com ...) | 25 |
| Brand impersonation (e.g. "paypal" in a fake domain) | 25 |
| Link to a downloadable file (.apk, .exe, .zip ...) | 25 |
| Punycode (xn--) look-alike domain | 20 |
| "@" character in the URL | 20 |
| HTTP instead of HTTPS | 15 |
| Suspicious domain ending (.xyz, .top, .tk ...) | 15 |
| Redirect parameter inside the URL | 12 |
| Unusual port number | 10 |
| Too many subdomains | 10 |
| Many hyphens in the domain | 8 |
| Very long URL (over 100 characters) | 8 |
| Many digits in the domain / heavy encoding | 6 |
| Suspicious keywords (login, verify, otp, kyc ...) | 7 each, max 25 |
The points are our own estimates and can be tuned in `analyzer.py`.
## Installation and Running (Windows)
**Requirements:** Python 3.8 or newer and a modern browser (Chrome or Edge).
1. Clone the repository and open the folder:
   ```
   git clone https://github.com/<your-username>/QRShield.git
   cd QRShield
   ```
2. Create and activate a virtual environment:
   ```
   python -m venv venv
   venv\Scripts\activate
   ```
3. Install the dependencies:
   ```
   pip install -r requirements.txt
   ```
4. Start the server:
   ```
   python app.py
   ```
5. Open **http://127.0.0.1:5000** in your browser.
On Linux or macOS, activate the environment with `source venv/bin/activate` instead.
> Camera access works on `localhost` / `127.0.0.1` or on HTTPS pages only. This is a browser rule. If the camera is not available, use the **Upload Image** tab.
## Optional: VirusTotal Check
By default QRShield uses only local analysis. To add a VirusTotal reputation check, get a free API key from [virustotal.com](https://www.virustotal.com) and set it before starting the server (Command Prompt):
```
set VT_API_KEY=your_key_here
python app.py
```
The key is read by the Flask server only and is never sent to the browser. Do not commit your key to GitHub.
## Sample Test Results
These are real scores produced by the analyzer:
| URL | Score | Status |
|---|---|---|
| `https://www.wikipedia.org` | 0 | Safe Indicators Detected |
| `http://example.com` | 15 | Safe Indicators Detected (HTTP warning) |
| `https://bit.ly/3abcXYZ` | 25 | Suspicious URL |
| `http://free-gift-prize.tk/claim/reward` | 55 | Suspicious URL |
| `https://paytm.account-verify.top/kyc-update?otp=1` | 65 | High Risk URL |
| `http://192.168.1.5/secure-login-verify.xyz` | 66 | High Risk URL |
| `http://paypal-secure-login.verify-account.xyz/update` | 88 | High Risk URL |
| `hello world` | – | Rejected (not a web link) |
## Limitations
- Detection is rule-based, so a brand-new phishing site with a clean-looking address may score low.
- A genuine site can occasionally score higher than it deserves.
- Only the text of the link is analysed. The page itself is not opened, and shortened links are not expanded.
- Domain age and SSL certificate details are not checked.
## Future Scope
- Add a machine learning model trained on a phishing URL dataset
- Safely expand shortened URLs to reveal the final destination
- Check domain age and SSL certificate details
- Add Google Safe Browsing / PhishTank lookups
- Support QR codes with Wi-Fi, UPI payment or contact card data
- Browser extension and mobile app
## Author
**Katam Pranathi**
Enrollment Number: 92400118524
B.Tech (AI & ML), 3rd Year
Guide: Prof. Vishaka Pande
## Disclaimer
This project is for educational purposes only. Results are risk estimates and should not be treated as a guarantee of safety. Always be careful before entering passwords or payment details on any website.
