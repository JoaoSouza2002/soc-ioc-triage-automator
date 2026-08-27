import concurrent.futures
import json
import os
import socket
from datetime import datetime

import requests

WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "wordlists", "subdomains-top5000.txt")

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    5984: "CouchDB", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

SENSITIVE_KEYWORDS = [
    "admin", "dev", "staging", "stage", "test", "internal", "intranet",
    "vpn", "api", "db", "database", "backup", "git", "jenkins",
    "phpmyadmin", "cpanel", "remote", "portal", "secure", "panel",
    "sandbox", "demo", "old", "beta", "preprod", "uat", "monitor",
    "grafana", "kibana", "jira", "confluence", "gitlab", "ci",
]

RISKY_PORTS = {
    21: "FTP exposto (protocolo sem criptografia, comum em brute-force)",
    23: "Telnet exposto (protocolo sem criptografia)",
    445: "SMB exposto (risco de EternalBlue e movimentação lateral)",
    1433: "Banco de dados MSSQL exposto publicamente",
    3306: "Banco de dados MySQL exposto publicamente",
    3389: "RDP exposto (alvo comum de brute-force/ransomware)",
    5432: "Banco de dados PostgreSQL exposto publicamente",
    5900: "VNC exposto",
    6379: "Cache Redis exposto (frequentemente sem autenticação)",
    9200: "Elasticsearch exposto (frequentemente sem autenticação)",
    11211: "Memcached exposto (risco de amplificação DDoS)",
    27017: "Banco de dados MongoDB exposto publicamente",
}

def load_wordlist():
    """
    Carrega a wordlist de subdomínios (SecLists subdomains-top1million-5000,
    de danielmiessler/SecLists, MIT license) usada para o brute-force DNS.
    """
    try:
        with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        return []

def enumerate_crtsh(domain: str) -> set:
    """
    Enumeração passiva via Certificate Transparency logs (crt.sh) — nenhum
    pacote é enviado ao alvo, apenas lê certificados SSL já emitidos.
    """
    try:
        response = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=25,
            headers={"User-Agent": "soc-ioc-triage-automator"},
        )
        if response.status_code != 200:
            return set()
        found = set()
        for entry in response.json():
            for name in entry.get("name_value", "").split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    found.add(name)
        return found
    except Exception:
        return set()

def _resolve(hostname: str):
    try:
        return hostname, socket.gethostbyname(hostname)
    except socket.gaierror:
        return hostname, None

def resolve_all(hostnames, max_workers: int = 80) -> dict:
    """
    Resolve uma lista de hostnames para IPv4 em paralelo. Consultas DNS vão
    para o resolver configurado na máquina, não tocam diretamente o alvo.
    """
    resolved = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for hostname, ip in ex.map(_resolve, hostnames):
            if ip:
                resolved[hostname] = ip
    return resolved

def scan_ports(ip: str, ports: dict = COMMON_PORTS, timeout: float = 0.7, max_workers: int = 24) -> list:
    """
    TCP connect scan (sem privilégios especiais) numa lista curada de portas
    relevantes para triagem de bug bounty/pentest. Envolve conexões diretas
    ao host — só deve ser usado contra alvos autorizados.
    """
    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except Exception:
            return None

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for result in ex.map(check, ports.keys()):
            if result:
                open_ports.append(result)
    return sorted(open_ports)

def categorize(subdomain: str, open_ports: list):
    """
    Heurística de priorização: nome do subdomínio sugerindo superfície
    sensível (admin, dev, api...) e/ou portas de serviços de alto risco
    expostos (bancos de dados, RDP, VNC etc).
    """
    reasons = []
    lowered = subdomain.lower()
    hit_keywords = [kw for kw in SENSITIVE_KEYWORDS if kw in lowered]
    if hit_keywords:
        reasons.append(f"Nome sugere superfície sensível ({', '.join(hit_keywords)})")

    risky_hits = [RISKY_PORTS[p] for p in open_ports if p in RISKY_PORTS]
    reasons.extend(risky_hits)

    if risky_hits:
        severity = "HIGH"
    elif hit_keywords or open_ports:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return severity, reasons

def run_recon(domain: str, progress_callback=None) -> list:
    """
    Orquestra o pipeline completo de reconhecimento de superfície de ataque:
    enumeração passiva (crt.sh) + brute-force DNS (wordlist), resolução de
    IP, varredura de portas comuns e categorização de sensibilidade.
    progress_callback(str), se informado, recebe atualizações de status.
    """
    def notify(msg):
        if progress_callback:
            progress_callback(msg)

    notify(f"Consultando Certificate Transparency (crt.sh) para {domain}...")
    passive_names = enumerate_crtsh(domain)

    wordlist = load_wordlist()
    notify(f"Testando {len(wordlist)} subdomínios via brute-force DNS...")
    candidates = [f"{word}.{domain}" for word in wordlist]
    active_resolved = resolve_all(candidates)

    remaining = [n for n in passive_names if n not in active_resolved]
    notify(f"Resolvendo {len(remaining)} subdomínios encontrados via crt.sh...")
    passive_resolved = resolve_all(remaining)

    all_resolved = {**active_resolved, **passive_resolved}
    notify(f"{len(all_resolved)} subdomínios ativos encontrados. Varrendo portas comuns...")

    results = []
    for i, (subdomain, ip) in enumerate(sorted(all_resolved.items()), start=1):
        notify(f"Varrendo portas ({i}/{len(all_resolved)}): {subdomain}")
        open_ports = scan_ports(ip)
        severity, reasons = categorize(subdomain, open_ports)
        results.append({
            "subdomain": subdomain,
            "ip": ip,
            "open_ports": [{"port": p, "service": COMMON_PORTS.get(p, "?")} for p in open_ports],
            "severity": severity,
            "reasons": reasons,
        })

    results.sort(key=lambda r: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[r["severity"]])
    notify(f"Concluído: {len(results)} subdomínios mapeados.")
    return results

def save_recon_report(domain: str, results: list) -> str:
    """
    Persiste o resultado do recon em JSON na pasta reports/, seguindo o
    mesmo padrão de arquivamento de evidências do restante da ferramenta.
    """
    os.makedirs("reports", exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    safe_domain = domain.replace("/", "_")
    path = f"reports/recon_{safe_domain}_{timestamp_str}.json"
    payload = {
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "subdomains_found": len(results),
        "results": results,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=4, default=str)
    return path
