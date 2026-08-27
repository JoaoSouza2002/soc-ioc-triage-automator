import os
import sys
from rich import box
from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

# Força UTF-8 no console do Windows: o console legado (cp1252/cp437,
# comum em locales pt-BR) derruba o programa com UnicodeEncodeError ao
# tentar exibir os ícones e bordas usados na UI.
if sys.platform == "win32":
    os.system("chcp 65001 > nul")
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

from ioc_core import (
    VT_API_KEY,
    is_shortened_url,
    run_full_triage,
    save_artifacts,
)

# Inicializa o console do Rich para renderização rica de interface no terminal
console = Console()

def print_boot_sequence():
    """
    Renderiza o banner de abertura e o status de disponibilidade de cada
    módulo de Threat Intelligence (chave de API configurada ou não).
    """
    console.print()
    banner = Panel(
        Align.center(
            "[bold bright_green]◢◤ S.O.C. IOC TRIAGE AUTOMATOR ◥◣[/bold bright_green]\n"
            "[cyan]Threat Intelligence & Automated IOC Triage Engine[/cyan]\n"
            "[dim white]VirusTotal  ·  WHOIS[/dim white]"
        ),
        box=box.DOUBLE,
        border_style="bright_green",
        padding=(1, 6)
    )
    console.print(banner)
    console.print()

    def status_line(label: str, ok: bool):
        dot = "[bold green]●[/bold green]" if ok else "[bold red]○[/bold red]"
        state = "[bold green]ONLINE[/bold green]" if ok else "[bold red]OFFLINE (chave ausente)[/bold red]"
        console.print(f"  {dot} {label:<20} {state}")

    status_line("VirusTotal API", bool(VT_API_KEY))
    console.print(f"  [bold green]●[/bold green] {'WHOIS Resolver':<20} [bold green]READY[/bold green]")
    console.print()

def main():
    os.system('cls' if os.name == 'nt' else 'clear')
    print_boot_sequence()

    while True:
        console.print("\n" + "─" * 60, style="dim green")
        user_input = Prompt.ask("[bold magenta]›[/bold magenta] [bold]Insira o IoC para triagem (URL, Domínio, IP ou E-mail)[/bold] [dim](ou 'sair')[/dim]")

        if user_input.lower() in ['sair', 'exit', 'quit']:
            console.print("[yellow][!] Encerrando execução do automatizador de triagem. Finalizado.[/yellow]")
            break

        if not user_input.strip():
            continue

        if is_shortened_url(user_input.strip()):
            with console.status("[cyan]Identificado indicador ofuscado via encurtador. Expandindo...[/cyan]", spinner="dots"):
                report_data = run_full_triage(user_input)
        else:
            report_data = run_full_triage(user_input)

        if not report_data:
            console.print("[red][-] Erro: Entrada sintaticamente inválida ou IoC malformado.[/red]")
            continue

        # Extração Automática de IoCs (IOC Summary)
        table = Table(title="[bold]IOC Extraction Summary[/bold]", title_justify="left", box=box.SIMPLE_HEAVY, border_style="dim green", header_style="bold bright_cyan")
        table.add_column("Artefato", style="cyan")
        table.add_column("Valor Extraído", style="yellow")
        table.add_row("Detected Type", report_data["ioc_type"])
        table.add_row("Isol. Domain", escape(report_data["domain"] or "None"))
        table.add_row("Isol. IP", escape(report_data["ip"] or "None"))
        table.add_row("Isol. E-mail", escape(report_data.get("email") or "None"))
        table.add_row("Target URL", escape(report_data["expanded_url"] or "None"))
        console.print(table)

        console.print(f"[bold green][+] Artefato Higienizado (Defanged):[/bold green] [yellow]{escape(report_data['defanged_ioc'])}[/yellow]")

        if report_data["domain"]:
            if report_data.get("whois_error"):
                console.print(f"[yellow][-] WHOIS: {escape(report_data['whois_error'])}[/yellow]")
            else:
                console.print(f"[green][✓] Criado em:[/green] {escape(str(report_data['whois_created']))} | [green]Idade do domínio:[/green] {report_data['whois_age_days']} dias")

        if report_data["vt_error"]:
            console.print(f"[red][-] Erro Threat Intel (VirusTotal): {escape(report_data['vt_error'])}[/red]")
        else:
            table_class = Table(title="[bold]IOC Classification & Reputation[/bold]", title_justify="left", box=box.SIMPLE_HEAVY, border_style="dim green", header_style="bold bright_cyan")
            table_class.add_column("Métrica", style="cyan")
            table_class.add_column("Veredito", style="yellow")
            table_class.add_row("Detection Ratio", report_data['vt_detection_ratio'])
            table_class.add_row("Detection Confidence", report_data['vt_detection_confidence'])
            table_class.add_row("Malicious Engines", str(report_data['vt_malicious']))
            table_class.add_row("Suspicious Engines", str(report_data['vt_suspicious']))
            console.print(table_class)

            risk_icon = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟢"}.get(report_data["risk_score"], "⚪")
            console.print(Panel(
                Align.center(f"[bold {report_data['risk_color']}]{risk_icon}  RISK SCORE VERDICT: {report_data['risk_score']}  {risk_icon}[/bold {report_data['risk_color']}]"),
                box=box.HEAVY,
                border_style=report_data['risk_color']
            ))

            # Mapeamento de Associações em Potencial ao Framework MITRE ATT&CK
            if report_data["risk_score"] in ["HIGH", "MEDIUM"]:
                console.print("\n[bold red][🚨] Potential MITRE ATT&CK Associations (Hypothesis Testing):[/bold red]")
                if report_data["ioc_type"] in ["URL", "URL_WITH_IP"]:
                    console.print("    - [bold]TA0001 - Initial Access[/bold] (Possible Phishing or Drive-by Compromise campaign)")
                console.print("    - [bold]TA0011 - Command and Control[/bold] (Potential malicious external callback infrastructure)")

        txt_path, json_path = save_artifacts(report_data)
        console.print(f"[dim green][+] Evidências arquivadas: {txt_path} e {json_path}[/dim green]")

if __name__ == "__main__":
    main()
