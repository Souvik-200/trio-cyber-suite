# CYBER TOOL KIT

A combined CLI toolkit for hackathon demos:
1. PhishShield — Phishing URL detector (heuristics + optional Google Safe Browsing & VirusTotal)
2. Cyber Eye — Real-time network threat monitor (pyshark/live or simulate)
3. SecureID+ — Fake login page / form analyzer (URL or local HTML)

## Windows setup (step-by-step)

1. Install Python 3.11+ from python.org and add to PATH.
2. Open PowerShell (Run as Administrator recommended for captures).
3. Clone or copy the project folder.

4. Create venv and install dependencies:


5. Optional: for real packet capture (Cyber Eye live):
- Install Npcap (https://nmap.org/npcap/)
- Install Wireshark which provides `tshark` (https://www.wireshark.org/)
- Ensure `tshark.exe` is in PATH
- Run PowerShell as Administrator and start `cyber_toolkit.py`

6. Configure API keys:
- Copy `config.example.yaml` to `config.yaml` and fill any API keys you want to use.
- Google Safe Browsing API and VirusTotal both require sign-up and keys.

## Running
From project root, run:

Choose `1`, `2`, or `3` for the corresponding tool.

## Demo tips
- Use SecureID+ against `sample_data/sample_login.html` to show warnings.
- Use Cyber Eye simulate mode for safe live demo.
- Use PhishShield with and without `config.yaml` keys to show heuristics and external API checks.

## Ethics
Only test networks and devices for which you have permission. This toolkit is for defensive/educational use only.
