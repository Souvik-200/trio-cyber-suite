# cyber_toolkit.py
import sys
import os
import yaml
from rich import print
from rich.console import Console
from rich.text import Text
from rich.panel import Panel
from tools.phishshield_module import PhishShield
from tools.cyber_module import CyberEye
from tools.secureid_module import SecureID
from tools import utils

console = Console()

WELCOME =Text("""
  _____    _     ___                          
 |_   _| _(_)___/ __| ___ __ _  _ _ _ ___     
   | || '_| |___\__ \/ -_) _| || | '_/ -_)    
   |_||_| |_|   |___/\___\__|\_,_|_|_\___|    
  / __|  _| |__  ___ _ _  / __|_  _(_) |_ ___ 
 | (_| || | '_ \/ -_) '_| \__ \ || | |  _/ -_)
  \___\_, |_.__/\___|_|   |___/\_,_|_|\__\___|
      |__/                                    
           >_ Developed by Souvik Sarkar [date:15/11/2025]
          
""")
WELCOME.stylize("bold red", 0,100)
WELCOME.stylize("bold green", 100, 200)
WELCOME.stylize("bold blue", 200)

def load_config():
    cfg_path = "config.yaml"
    if not os.path.exists(cfg_path):
        console.print("[bold red]Warning:[/] config.yaml not found. Loading defaults. Create config.yaml from config.example.yaml for API keys.")
        return {}
    with open(cfg_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}

def main():
    os.system("")  # enable colors on Windows
    console.print(Panel.fit(WELCOME,title="[bold green]CYBER TOOL KIT[/]",subtitle="[bold yellow]Select tool: [1]=PhishShield [2]=CyberEye [3]=SecureID+[/]"))
    cfg = load_config()
    utils.print_ethics_note()
    while True:
        print("\n[bold blue]Choose tool [|1|2|3|] or q to quit:[/]")
        choice = input(">>> ").strip().lower()
        if choice in {"q", "quit", "exit"}:
            print("[green]Goodbye — stay ethical![/]")
            sys.exit(0)
        if choice == "1":
            ph = PhishShield(cfg)
            ph.run_interactive()
        elif choice == "2":
            ce = CyberEye(cfg)
            ce.run_interactive()
        elif choice == "3":
            si = SecureID(cfg)
            si.run_interactive()
        else:
            print("[red]Invalid choice. Enter 1, 2, 3 or q.[/]")


if __name__ == "__main__":
    main()
