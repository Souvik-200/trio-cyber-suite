# tools/utils.py
import socket
from rich import print
from rich.panel import Panel

def is_valid_ip(address):
    try:
        socket.inet_aton(address)
        return True
    except Exception:
        return False

def humanize_score(score):
    if score >= 75:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"

def print_ethics_note():
    print(Panel.fit(
        "[bold yellow]ETHICS & SAFETY:[/]\n"
        "Only run network capture and scans on networks and devices you own or have explicit permission to test.\n"
        "This toolkit is for defensive/educational use only.",
        title="IMPORTANT"
    ))
