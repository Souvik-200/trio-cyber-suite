# tools/cybereye_module.py
import os
import time
import json
import threading
from rich import print
from rich.table import Table
from rich.console import Console
from tools.utils import is_valid_ip
console = Console()

ALERTS_FILE = "tools/alerts.json"

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except Exception:
    PYSHARK_AVAILABLE = False

def save_alert(alert):
    alerts = []
    if os.path.exists(ALERTS_FILE):
        try:
            with open(ALERTS_FILE, "r", encoding="utf-8") as f:
                alerts = json.load(f)
        except Exception:
            alerts = []
    alerts.insert(0, {"time": time.time(), **alert})
    alerts = alerts[:200]
    with open(ALERTS_FILE, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)

class CyberEye:
    def __init__(self, config):
        self.config = config or {}

    def basic_alert(self, typ, msg, src=None, extra=None):
        alert = {"type": typ, "msg": msg}
        if src: alert["src"] = src
        if extra: alert["extra"] = extra
        save_alert(alert)
        console.print(f"[red][ALERT][/red] {typ} - {msg} {('from '+src) if src else ''}")

    def run_pyshark_live(self):
        if not PYSHARK_AVAILABLE:
            console.print("[yellow]Pyshark not available; live sniff requires tshark & pyshark.[/]")
            return
        console.print("[green]Starting live capture via pyshark... (Ctrl+C to stop)[/]")
        try:
            cap = pyshark.LiveCapture(interface=None)  # default interface
            def process(pkt):
                try:
                    # Quick heuristics
                    if hasattr(pkt, 'arp'):
                        self.basic_alert("ARP", "ARP packet observed", src=str(getattr(pkt.ip, "src", "unknown")))
                    if hasattr(pkt, 'tcp'):
                        flags = pkt.tcp.flags
                        # detect many SYNs (simple heuristic not counting per src — demo only)
                        if "SYN" in str(flags) and not "ACK" in str(flags):
                            self.basic_alert("SYN", "SYN packet (possible scan)", src=str(getattr(pkt.ip,'src', 'unknown')))
                except Exception:
                    pass
            for p in cap.sniff_continuously():
                process(p)
        except KeyboardInterrupt:
            console.print("[cyan]Live capture stopped.[/]")
        except Exception as e:
            console.print("[red]Error starting live capture:[/]", e)

    def simulate_mode(self):
        console.print("[blue]Running simulate/demo mode — safe for hackathon demo.[/]")
        # Generate simulated alerts
        demo_alerts = [
            {"type":"port_scan","msg":"Multiple SYNs to many ports","src":"192.168.1.100"},
            {"type":"arp_spoof","msg":"Suspicious ARP replies seen","src":"192.168.1.5"},
            {"type":"dos","msg":"Large number of ICMP packets (possible DoS)", "src":"10.0.0.23"}
        ]
        for a in demo_alerts:
            time.sleep(1.2)
            save_alert(a)
            console.print(f"[red][DEMO ALERT][/red] {a['type']} - {a['msg']} from {a['src']}")
        console.print("[green]Simulation complete. Alerts are saved to tools/alerts.json[/]")

    def read_alerts_and_print(self):
        if not os.path.exists(ALERTS_FILE):
            console.print("[yellow]No alerts file found yet. Run capture or simulate first.[/]")
            return
        with open(ALERTS_FILE, "r", encoding="utf-8") as f:
            alerts = json.load(f)
        t = Table(title="Recent Alerts")
        t.add_column("Time")
        t.add_column("Type")
        t.add_column("Source")
        t.add_column("Message")
        for a in alerts[:50]:
            t.add_row(time.strftime("%H:%M:%S", time.localtime(a['time'])), a.get("type","-"), a.get("src","-"), a.get("msg","-"))
        console.print(t)

    def run_interactive(self):
        console.print("[bold green]Cyber Eye — Real-Time Network Threat Monitor[/]")
        console.print("[bold purple]Options:[/]","[green] [1] Live capture (pyshark)[/]","[blue][2] Simulate/demo (safe)[/]","[red] [3] View recent alerts [/]","[yellow][b] Back[/]")
        while True:
            ch = input("CE>>> ").strip().lower()
            if ch in {"b","back"}:
                return
            if ch == "1":
                if not PYSHARK_AVAILABLE:
                    console.print("[yellow]pyshark not installed or tshark missing. Use option 2 for demo or install tshark & pyshark.[/]")
                    continue
                self.run_pyshark_live()
            elif ch == "2":
                self.simulate_mode()
            elif ch == "3":
                self.read_alerts_and_print()
            else:
                console.print("[red]Invalid. Choose 1/2/3 or b.[/]")
