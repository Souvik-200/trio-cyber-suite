# tools/secureid_module.py
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import tldextract
from rich import print
from rich.table import Table
from rich.console import Console

console = Console()

class SecureID:
    def __init__(self, config):
        self.config = config or {}
        self.whitelist = set(self.config.get("whitelist_domains", []))

    def fetch(self, target):
        if target.startswith("http://") or target.startswith("https://"):
            try:
                r = requests.get(target, timeout=8)
                r.raise_for_status()
                return r.text, target
            except Exception as e:
                console.print("[red]Error fetching URL:[/]", e)
                return None, None
        else:
            # assume path to local HTML file
            try:
                with open(target, "r", encoding="utf-8") as f:
                    return f.read(), "file://" + target
            except Exception as e:
                console.print("[red]Error reading file:[/]", e)
                return None, None

    def analyze_html(self, html, base_url):
        soup = BeautifulSoup(html, "html.parser")
        issues = []
        # HTTPS check
        parsed = urlparse(base_url)
        if parsed.scheme != "https":
            issues.append("Page not served over HTTPS (insecure).")
        forms = soup.find_all("form")
        for i, f in enumerate(forms, start=1):
            has_pwd = any((inp.get("type") or "").lower() == "password" for inp in f.find_all("input"))
            if not has_pwd:
                continue
            action = f.get("action") or base_url
            action_url = urljoin(base_url, action)
            # action domain comparison
            try:
                a_host = urlparse(action_url).hostname or ""
                b_host = urlparse(base_url).hostname or ""
                if a_host and b_host and a_host != b_host:
                    issues.append(f"Form #{i} posts to external domain: {a_host}")
                # check whitelist
                ext = tldextract.extract(a_host)
                domain = ext.registered_domain
                if domain and domain not in self.whitelist and domain != (tldextract.extract(b_host).registered_domain):
                    issues.append(f"Form #{i} action domain '{domain}' not in whitelist.")
            except Exception:
                pass
            hidden_inputs = [inp for inp in f.find_all("input") if (inp.get("type") or "").lower() == "hidden"]
            if len(hidden_inputs) > 0:
                issues.append(f"Form #{i} contains {len(hidden_inputs)} hidden inputs (possible credential exfil).")
        # suspicious scripts
        scripts = soup.find_all("script")
        for s in scripts:
            text = s.string or ""
            if "eval(" in text or "document.write(" in text or "innerHTML" in text:
                issues.append("Suspicious inline script patterns found (eval / document.write / innerHTML).")
        # show summary
        return issues

    def run_interactive(self):
        console.print("[bold green]SecureID+ CLI — Fake Login Page / Form Analyzer[/]")
        while True:
            target = input("Enter URL or path to HTML (or 'b' back): ").strip()
            if target.lower() in {"b","back"}:
                return
            html, base = self.fetch(target)
            if not html:
                continue
            issues = self.analyze_html(html, base)
            if not issues:
                console.print("[green]No obvious issues detected.[/]")
            else:
                t = Table(title="Detected Warnings")
                t.add_column("Issue")
                for i in issues:
                    t.add_row(i)
                console.print(t)
