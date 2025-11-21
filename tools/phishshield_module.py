# tools/phishshield_module.py
import re
import datetime
import requests
import socket
import tldextract
import whois
from urllib.parse import urlparse
from difflib import SequenceMatcher
from rich import print
from rich.table import Table
from rich.console import Console
from tools.utils import humanize_score

console = Console()

POPULAR_DOMAINS = [
    "google.com", "facebook.com", "gmail.com", "amazon.com", "paypal.com",
    "apple.com","microsoft.com","linkedin.com","instagram.com","twitter.com"
]
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "sign_in", "log-in", "auth", "authenticate", "authentication",
    "secure-login", "secure_login", "secure", "secure-account", "account", "account-update",
    "account.verify", "verify", "verify-account", "verifyemail", "verify-email", "verify_now",
    "confirm", "confirm-account", "confirm-email", "confirm_now", "confirm_now",
    "password", "password-reset", "reset-password", "change-password", "update-password",
    "update", "update-account", "update-info", "update_now",
    "billing", "invoice", "invoice-pdf", "payment", "payment-failed", "failed-payment", "txn",
    "transaction", "pay", "pay_now", "payement", "wire-transfer", "remit", "remittance",
    "bank", "banking", "netbanking", "bankstatement", "viewstatement", "statement",
    "paypal", "paypal-login", "ebay-login", "amazon-login",
    "kyc", "verify-identity", "identity", "ssn", "social-security", "passport", "id-proof",
    "support", "help", "helpdesk", "support-team", "customer-service", "service",
    "admin", "admin-panel", "admin_login", "management", "mgmt", "manage-account",
    "portal", "console", "dashboard", "panel",
    "mail", "webmail", "email", "verify-email", "mailbox",
    "attachment", "download", "installer", ".exe", ".scr", ".zip", ".rar", ".iso", "run.exe",
    "click-here", "click_here", "open", "view", "viewnow", "access", "access-now",
    "unlock", "unlock-account", "locked-account", "disable", "disabled-account",
    "token", "session", "session-expired", "session_timeout",
    "urgent", "urgent-action", "action-required", "action_required", "update-required",
    "security-alert", "security-update", "alert", "notice", "notification",
    "unauthorized", "unusual-activity", "suspicious", "suspicious-login",
    "malware", "trojan", "exploit", "shell", "backdoor", "ransom", "ransomware",
    "bitcoin", "crypto", "voucher", "gift-card", "redeem", "claim", "prize", "reward",
    "coupon", "survey", "free", "limited-time", "limited_offer",
    "wp-login.php", "admin.php", "login.php", "sign_in.php", "validate.php", "auth.php",
    "verify.php", "account.php", "secure.php", "payment.php", "invoice.php", "update.php",
    ".env", "passwd", "shadow", "credentials", "credential", "ssh", "ftp", "telnet",
    "onedrive", "dropbox", "google-drive", "sharepoint", "shared", "securefile", "document",
    "secure-doc", "securefile", "attachment-id", "doc", "pdf", "docx","trycloudflare","LocalXpose",
]

class PhishShield:
    def __init__(self, config):
        self.config = config or {}
        self.gs_api_key = self.config.get("google_safe_browsing_api_key")
        self.vt_api = self.config.get("virustotal_api_key")

    def is_ip_domain(self, netloc):
        try:
            host = netloc.split(':')[0]
            socket.inet_aton(host)
            return True
        except:
            return False

    def has_https(self, url):
        return urlparse(url).scheme == 'https'

    def url_length(self, url):
        return len(url)

    def count_suspicious_keywords(self, url):
        u = url.lower()
        return sum(1 for k in SUSPICIOUS_KEYWORDS if k in u)

    def get_domain_age_days(self, domain):
        try:
            w = whois.whois(domain)
            cd = w.creation_date
            if isinstance(cd, list):
                cd = cd[0] if cd else None
            if not cd:
                return None
            if isinstance(cd, datetime.datetime):
                return (datetime.datetime.now() - cd).days
            return None
        except Exception:
            return None

    def similarity_to_popular(self, domain):
        best = 0.0
        for pd in POPULAR_DOMAINS:
            s = SequenceMatcher(None, domain, pd).ratio()
            best = max(best, s)
        return best

    def google_safe_browsing_lookup(self, url):
        if not self.gs_api_key:
            return None
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gs_api_key}"
        body = {
            "client": {"clientId":"cyber_tool_kit","clientVersion":"1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        try:
            r = requests.post(endpoint, json=body, timeout=8)
            if r.status_code == 200:
                j = r.json()
                return j.get("matches") is not None
        except Exception as e:
            console.log("[yellow]GSB API error:[/]", e)
        return None

    def virustotal_lookup(self, domain_or_url):
        if not self.vt_api:
            return None
        headers = {"x-apikey": self.vt_api}
        # Prefer domain endpoint for domain risk
        try:
            # domain report
            r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain_or_url}", headers=headers, timeout=8)
            if r.status_code == 200:
                return r.json()
        except Exception as e:
            console.log("[yellow]VT API error:[/]", e)
        return None

    def compute_score(self, url):
        reasons = []
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        netloc = parsed.netloc or parsed.path
        if not parsed.scheme:
            reasons.append("No scheme (http/https).")
        if self.is_ip_domain(netloc):
            reasons.append("Domain is an IP address.")
        if not self.has_https(url):
            reasons.append("Not HTTPS.")
        sk = self.count_suspicious_keywords(url)
        if sk:
            reasons.append(f"Contains suspicious keywords ({sk}).")
        ul = self.url_length(url)
        if ul > 75:
            reasons.append(f"Very long URL ({ul} chars).")
        ext = tldextract.extract(url)
        domain = ext.registered_domain or netloc
        age_days = None
        if domain:
            age_days = self.get_domain_age_days(domain)
            if age_days is not None and age_days < 90:
                reasons.append(f"New domain ({age_days} days).")
        sim = self.similarity_to_popular(domain or "")
        if sim > 0.75:
            reasons.append(f"Domain similar to popular domain (sim={sim:.2f}).")
        # score calc
        score = 0
        score += 30 if self.is_ip_domain(netloc) else 0
        score += 20 if not self.has_https(url) else 0
        score += min(30, sk*10)
        if age_days and age_days < 365:
            score += 15
        if ul > 75:
            score += 10
        if sim > 0.75:
            score += int((sim - 0.75) * 100)
        # external services
        gsb = self.google_safe_browsing_lookup(url)
        if gsb is True:
            reasons.append("Google Safe Browsing: MALICIOUS")
            score = max(score, 85)
        elif gsb is False:
            reasons.append("Google Safe Browsing: Clean")
        vt = None
        try:
            vt = self.virustotal_lookup(domain)
            if vt:
                reasons.append("VirusTotal: report fetched (check details).")
        except Exception:
            pass
        if score > 100: score = 100
        verdict = "PHISHING" if score >= 60 else ("SUSPICIOUS" if score >= 30 else "SAFE")
        return {"url": url, "verdict": verdict, "score": score, "reasons": reasons, "domain": domain, "vt": vt}

    def run_interactive(self):
        print("[bold green]PhishShield — Advanced Phishing URL Detector[/]")
        while True:
            url = input("Enter URL (or 'b' back): ").strip()
            if url.lower() in {"b","back"}:
                return
            if not url:
                continue
            if not url.startswith("http"):
                url = "http://" + url
            result = self.compute_score(url)
            self.display_result(result)

    def display_result(self, result):
        t = Table(title=f"Result: {result['verdict']} — Score {result['score']}")
        t.add_column("Field")
        t.add_column("Value")
        t.add_row("URL", result["url"])
        t.add_row("Domain", str(result.get("domain","-")))
        t.add_row("Verdict", result["verdict"])
        t.add_row("Risk Level", humanize_score(result['score']))
        if result.get("reasons"):
            t.add_row("Reasons", "\n".join(result["reasons"]))
        console.print(t)
        if result.get("vt"):
            console.print("[cyan]VirusTotal data included. Inspect vt in code for details.[/]")
