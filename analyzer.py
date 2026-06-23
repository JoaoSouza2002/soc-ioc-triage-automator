import os
import re
import json
import ipaddress
from datetime import datetime
from urllib.parse import urlparse
import requests
import whois
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

# Carrega as variáveis de ambiente a partir do arquivo .env
load_dotenv()

# Inicializa o console do Rich para renderização rica de interface no terminal
console = Console()

# Recupera a chave de API do VirusTotal
VT_API_KEY = os.getenv("VT_API_KEY")

def validate_and_parse_input(user_input: str):
    """
    Valida o input e extrai os IoCs (IP, Domínio e URL).
    Garante que strings aleatórias sem estrutura válida sejam rejeitadas.
    """
    cleaned_input = user_input.strip()
    
    # 1. Validação como Endereço IP puro
    try:
        ip_obj = ipaddress.ip_address(cleaned_input)
        return {"type": "IP", "ip": str(ip_obj), "domain": None, "url": None}
    except ValueError:
        pass

    # 2. Validação e ajuste de domínios ou URLs
    if not cleaned_input.startswith(('http://', 'https://')):
        if re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', cleaned_input):
            return {"type": "DOMAIN", "ip": None, "domain": cleaned_input, "url": None}
        else:
            url_to_parse = 'http://' + cleaned_input
        
        if '.' not in cleaned_input:
            return None
    else:
        url_to_parse = cleaned_input

    parsed = urlparse(url_to_parse)
    netloc = parsed.netloc.split(':')[0]

    if not netloc or '.' not in netloc:
        return None

    try:
        ipaddress.ip_address(netloc)
        return {"type": "URL_WITH_IP", "ip": netloc, "domain": None, "url": url_to_parse}
    except ValueError:
        return {"type": "URL", "ip": None, "domain": netloc, "url": url_to_parse}

def defang_url(url: str) -> str:
    """
    Sanitiza o IoC (Defanging) modificando esquemas http/https
    e aplicando máscaras nos delimitadores [.] de forma abrangente.
    """
    defanged = re.sub(r'^https', 'hxxps', url)
    defanged = re.sub(r'^http', 'hxxp', defanged)
    defanged = defanged.replace('.', '[.]')
    return defanged

def expand_url(url: str) -> str:
    """
    Efetua o de-obfuscation de links encurtados avaliando os redirecionamentos
    através de uma requisição segura do tipo HTTP HEAD.
    """
    shorteners = ['bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'is.gd']
    parsed_url = urlparse(url)
    
    if parsed_url.netloc in shorteners:
        console.print(f"[yellow][!] Identificado indicador ofuscado via encurtador ({parsed_url.netloc}). Expandindo...[/yellow]")
        try:
            response = requests.head(url, allow_redirects=True, timeout=5)
            return response.url
        except requests.RequestException as e:
            console.print(f"[red][-] Falha na resolução do redirecionamento HTTP: {e}[/red]")
            return url
    return url

def get_whois_info(domain: str):
    """
    Consulta dados de registro WHOIS e calcula a idade do domínio em dias.
    """
    if not domain:
        return None
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        registrar = w.registrar
        
        domain_age_days = "N/A"
        if isinstance(creation_date, datetime):
            domain_age_days = (datetime.now() - creation_date).days
            
        return {
            "creation_date": creation_date.strftime("%Y-%m-%d") if isinstance(creation_date, datetime) else "Não disponível",
            "domain_age_days": domain_age_days,
            "registrar": registrar or "Não disponível"
        }
    except Exception:
        return {"creation_date": "Não disponível", "domain_age_days": "N/A", "registrar": "Não disponível"}

def check_virustotal(ioc_type: str, value: str):
    """
    Consome a API v3 do VirusTotal, calcula o Detection Ratio,
    Confidence e aplica uma lógica estrita de severidade focada em SOC.
    """
    if not VT_API_KEY:
        return {"error": "VT_API_KEY ausente", "risk_score": "UNKNOWN", "ratio": "0/0", "confidence": "0%", "malicious": 0, "suspicious": 0, "harmless": 0}

    if ioc_type in ["IP", "URL_WITH_IP"]:
        url_api = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        console.print(f"[cyan][*] Consultando reputação do IP '[bold]{value}[/bold]' no VirusTotal...[/cyan]")
    else:
        url_api = f"https://www.virustotal.com/api/v3/domains/{value}"
        console.print(f"[cyan][*] Consultando reputação do Domínio '[bold]{value}[/bold]' no VirusTotal...[/cyan]")

    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}

    try:
        response = requests.get(url_api, headers=headers, timeout=10)
        if response.status_code == 200:
            dados = response.json()
            stats = dados['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            harmless = stats.get('harmless', 0)
            undetected = stats.get('undetected', 0)
            
            # Cálculo do Reputation / Detection Ratio e Detection Confidence
            total_engines = malicious + suspicious + harmless + undetected
            detection_ratio = f"{malicious}/{total_engines}"
            
            confidence = 0.0
            if total_engines > 0:
                confidence = round((malicious / total_engines) * 100, 2)
            detection_confidence = f"{confidence}%"
            
            # Lógica Proativa de Risco alinhada ao SOC (Mínimo de 1 motor detectado = HIGH RISK)
            if malicious >= 1:
                risk_score = "HIGH"
                risk_color = "red"
            elif suspicious >= 3:
                risk_score = "MEDIUM"
                risk_color = "orange1"
            else:
                risk_score = "LOW"
                risk_color = "green"

            return {
                "error": None,
                "risk_score": risk_score,
                "risk_color": risk_color,
                "detection_ratio": detection_ratio,
                "detection_confidence": detection_confidence,
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless
            }
        return {"error": f"HTTP {response.status_code}", "risk_score": "UNKNOWN", "detection_ratio": "0/0", "detection_confidence": "0%", "malicious": 0, "suspicious": 0, "harmless": 0}
    except Exception as e:
        return {"error": str(e), "risk_score": "UNKNOWN", "detection_ratio": "0/0", "detection_confidence": "0%", "malicious": 0, "suspicious": 0, "harmless": 0}

def save_artifacts(artifacts: dict):
    """
    Persiste as evidências coletadas em relatórios TXT estruturados e JSON bruto.
    """
    os.makedirs("reports", exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    
    txt_path = f"reports/analysis_{timestamp_str}.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("==================================================\n")
        f.write("           SOC INCIDENT EVIDENCE REPORT           \n")
        f.write("==================================================\n")
        f.write(f"Data/Hora da Triagem : {datetime.now().isoformat()}\n")
        f.write(f"Tipo de IoC Detectado: {artifacts['ioc_type']}\n")
        f.write(f"Valor Original Input : {artifacts['original_input']}\n")
        f.write(f"URL Expandida        : {artifacts['expanded_url'] or 'N/A'}\n")
        f.write(f"IoC Desarmado        : {artifacts['defanged_ioc']}\n")
        f.write(f"Domínio Isolado      : {artifacts['domain'] or 'N/A'}\n")
        f.write(f"IP Isolado           : {artifacts['ip'] or 'N/A'}\n")
        f.write("--------------------------------------------------\n")
        f.write(f"WHOIS Criado em      : {artifacts['whois_created']}\n")
        f.write(f"WHOIS Idade (Dias)   : {artifacts['whois_age_days']}\n")
        f.write(f"WHOIS Registrar      : {artifacts['whois_registrar']}\n")
        f.write("--------------------------------------------------\n")
        f.write(f"VirusTotal Ratio     : {artifacts['vt_detection_ratio']}\n")
        f.write(f"VirusTotal Confidence: {artifacts['vt_detection_confidence']}\n")
        f.write(f"Risk Score Veredito  : {artifacts['risk_score']}\n")
        f.write("==================================================\n")

    json_path = f"reports/analysis_{timestamp_str}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(artifacts, f, indent=4, default=str)

    console.print(f"[dim green][+] Evidências arquivadas: {txt_path} e {json_path}[/dim green]")

def main():
    os.system('cls' if os.name == 'nt' else 'clear')
    
    # Banner ajustado e limpo, removendo termos de autodeclaração comerciais
    console.print(Panel.fit(
        "[bold cyan]SOC IOC Triage Automator[/bold cyan]\n"
        "[small]SOC Threat Intelligence & IOC Triage Automation[/small]",
        border_style="cyan"
    ))
    
    while True:
        console.print("\n" + "─" * 60, style="dim")
        user_input = Prompt.ask("[bold magenta]Insira o IoC para triagem (URL, Domínio ou IP)[/bold magenta] (ou 'sair')")
        
        if user_input.lower() in ['sair', 'exit', 'quit']:
            console.print("[yellow][!] Encerrando execução do automatizador de triagem. Finalizado.[/yellow]")
            break
            
        if not user_input.strip():
            continue
            
        ioc_data = validate_and_parse_input(user_input)
        if not ioc_data:
            console.print("[red][-] Erro: Entrada sintaticamente inválida ou IoC malformado.[/red]")
            continue

        expanded_url = None
        if ioc_data["type"] in ["URL", "URL_WITH_IP"]:
            expanded_url = expand_url(ioc_data["url"])
            ioc_data = validate_and_parse_input(expanded_url)
            ioc_data["url"] = expanded_url

        target_value = ioc_data["ip"] if ioc_data["ip"] else ioc_data["domain"]
        
        # Extração Automática de IoCs (IOC Summary)
        table = Table(title="[bold]IOC Extraction Summary[/bold]", title_justify="left", style="dim")
        table.add_column("Artefato", style="cyan")
        table.add_column("Valor Extraído", style="yellow")
        table.add_row("Detected Type", ioc_data["type"])
        table.add_row("Isol. Domain", ioc_data["domain"] or "None")
        table.add_row("Isol. IP", ioc_data["ip"] or "None")
        table.add_row("Target URL", ioc_data["url"] or "None")
        console.print(table)

        # Geração do Defang Inteligente
        defanged_value = defang_url(ioc_data["url"] if ioc_data["url"] else target_value)
        console.print(f"[bold green][+] Artefato Higienizado (Defanged):[/bold green] [yellow]{defanged_value}[/yellow]")

        # Coleta e validação de idade via WHOIS
        whois_data = {"creation_date": "N/A", "domain_age_days": "N/A", "registrar": "N/A"}
        if ioc_data["domain"]:
            console.print("[cyan][*] Consultando histórico de registro WHOIS...[/cyan]")
            whois_info = get_whois_info(ioc_data["domain"])
            if whois_info:
                whois_data = whois_info
                console.print(f"[green][✓] Criado em:[/green] {whois_data['creation_date']} | [green]Idade do domínio:[/green] {whois_data['domain_age_days']} dias")

        # Consulta à Inteligência de Ameaças
        vt_results = check_virustotal(ioc_data["type"], target_value)
        
        if vt_results.get("error"):
            console.print(f"[red][-] Erro Threat Intel: {vt_results['error']}[/red]")
        else:
            # Classificação estruturada do IoC contendo Ratio e Confidence
            table_class = Table(title="[bold]IOC Classification & Reputation[/bold]", title_justify="left", style="dim")
            table_class.add_column("Métrica", style="cyan")
            table_class.add_column("Veredito", style="yellow")
            table_class.add_row("Detection Ratio", vt_results['detection_ratio'])
            table_class.add_row("Detection Confidence", vt_results['detection_confidence'])
            table_class.add_row("Malicious Engines", str(vt_results['malicious']))
            table_class.add_row("Suspicious Engines", str(vt_results['suspicious']))
            console.print(table_class)

            console.print(f"[-] [bold]RISK SCORE VERDICT:[/bold] [bold {vt_results['risk_color']}] {vt_results['risk_score']} [/bold {vt_results['risk_color']}]")

            # Mapeamento de Associações em Potencial ao Framework MITRE ATT&CK
            if vt_results["risk_score"] in ["HIGH", "MEDIUM"]:
                console.print("\n[bold red][🚨] Potential MITRE ATT&CK Associations (Hypothesis Testing):[/bold red]")
                if ioc_data["type"] in ["URL", "URL_WITH_IP"]:
                    console.print("    - [bold]TA0001 - Initial Access[/bold] (Possible Phishing or Drive-by Compromise campaign)")
                console.print("    - [bold]TA0011 - Command and Control[/bold] (Potential malicious external callback infrastructure)")

        # Estruturação e gravação de metadados das evidências
        report_data = {
            "original_input": user_input,
            "ioc_type": ioc_data["type"],
            "expanded_url": ioc_data["url"],
            "domain": ioc_data["domain"],
            "ip": ioc_data["ip"],
            "defanged_ioc": defanged_value,
            "whois_created": whois_data["creation_date"],
            "whois_age_days": whois_data["domain_age_days"],
            "whois_registrar": whois_data["registrar"],
            "vt_malicious": vt_results.get("malicious", 0),
            "vt_suspicious": vt_results.get("suspicious", 0),
            "vt_detection_ratio": vt_results.get("detection_ratio", "0/0"),
            "vt_detection_confidence": vt_results.get("detection_confidence", "0%"),
            "risk_score": vt_results.get("risk_score", "UNKNOWN"),
            "timestamp": datetime.now().isoformat()
        }
        save_artifacts(report_data)

if __name__ == "__main__":
    main()