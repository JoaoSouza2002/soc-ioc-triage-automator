import os
import re
import json
import ipaddress
from datetime import datetime
from urllib.parse import urlparse
import requests
import whois
from dotenv import load_dotenv

# Carrega as variáveis de ambiente a partir do arquivo .env
load_dotenv()

# Recupera a chave de API do VirusTotal
VT_API_KEY = os.getenv("VT_API_KEY")

EMAIL_RE = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')

def validate_and_parse_input(user_input: str):
    """
    Valida o input e extrai os IoCs (IP, Domínio, URL ou E-mail).
    Garante que strings aleatórias sem estrutura válida sejam rejeitadas.
    """
    cleaned_input = user_input.strip()

    # 1. Validação como Endereço IP puro
    try:
        ip_obj = ipaddress.ip_address(cleaned_input)
        return {"type": "IP", "ip": str(ip_obj), "domain": None, "url": None, "email": None}
    except ValueError:
        pass

    # 2. Validação como E-mail
    if EMAIL_RE.match(cleaned_input):
        domain_part = cleaned_input.split('@', 1)[1]
        return {"type": "EMAIL", "ip": None, "domain": domain_part, "url": None, "email": cleaned_input}

    # 3. Validação e ajuste de domínios ou URLs
    if not cleaned_input.startswith(('http://', 'https://')):
        if re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', cleaned_input):
            return {"type": "DOMAIN", "ip": None, "domain": cleaned_input, "url": None, "email": None}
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
        return {"type": "URL_WITH_IP", "ip": netloc, "domain": None, "url": url_to_parse, "email": None}
    except ValueError:
        return {"type": "URL", "ip": None, "domain": netloc, "url": url_to_parse, "email": None}

def defang_url(value: str) -> str:
    """
    Sanitiza o IoC (Defanging) modificando esquemas http/https
    e aplicando máscaras nos delimitadores [.] e [@] de forma abrangente.
    """
    defanged = re.sub(r'^https', 'hxxps', value)
    defanged = re.sub(r'^http', 'hxxp', defanged)
    defanged = defanged.replace('.', '[.]')
    defanged = defanged.replace('@', '[@]')
    return defanged

SHORTENER_DOMAINS = ['bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'is.gd']

def is_shortened_url(url: str) -> bool:
    """
    Indica se o netloc da URL pertence a um encurtador conhecido,
    permitindo que a UI (CLI/GUI) sinalize a expansão antes de executá-la.
    """
    return urlparse(url).netloc in SHORTENER_DOMAINS

def expand_url(url: str) -> str:
    """
    Efetua o de-obfuscation de links encurtados avaliando os redirecionamentos
    através de uma requisição segura do tipo HTTP HEAD.
    """
    if is_shortened_url(url):
        try:
            response = requests.head(url, allow_redirects=True, timeout=5)
            return response.url
        except requests.RequestException:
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
            # Alguns registros WHOIS retornam data com timezone (ex: gTLDs
            # via RDAP) e outros sem; datetime.now() é naive, então precisa
            # ser ajustado para o mesmo tipo antes de subtrair.
            now = datetime.now(creation_date.tzinfo) if creation_date.tzinfo else datetime.now()
            domain_age_days = (now - creation_date).days

        return {
            "creation_date": creation_date.strftime("%Y-%m-%d") if isinstance(creation_date, datetime) else "Não disponível",
            "domain_age_days": domain_age_days,
            "registrar": registrar or "Não disponível",
            "error": None
        }
    except Exception as e:
        return {"creation_date": "Não disponível", "domain_age_days": "N/A", "registrar": "Não disponível", "error": str(e)}

def check_virustotal(ioc_type: str, value: str):
    """
    Consome a API v3 do VirusTotal, calcula o Detection Ratio,
    Confidence e aplica uma lógica estrita de severidade focada em SOC.
    """
    if not VT_API_KEY:
        return {"error": "VT_API_KEY ausente", "risk_score": "UNKNOWN", "ratio": "0/0", "confidence": "0%", "malicious": 0, "suspicious": 0, "harmless": 0}

    if ioc_type in ["IP", "URL_WITH_IP"]:
        url_api = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
    else:
        url_api = f"https://www.virustotal.com/api/v3/domains/{value}"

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
    Retorna os caminhos gerados para que a camada de UI decida como notificar.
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
        f.write(f"E-mail Isolado       : {artifacts.get('email') or 'N/A'}\n")
        f.write("--------------------------------------------------\n")
        if artifacts.get('whois_error'):
            f.write(f"WHOIS Erro           : {artifacts['whois_error']}\n")
        else:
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

    return txt_path, json_path

def run_full_triage(user_input: str):
    """
    Orquestra o pipeline completo de triagem (validação, expansão de URL,
    WHOIS e VirusTotal) e monta o dicionário de evidências pronto para ser
    exibido pela UI e persistido via save_artifacts.
    Retorna None se o input for sintaticamente inválido.
    """
    ioc_data = validate_and_parse_input(user_input)
    if not ioc_data:
        return None

    if ioc_data["type"] in ["URL", "URL_WITH_IP"]:
        expanded_url = expand_url(ioc_data["url"])
        ioc_data = validate_and_parse_input(expanded_url)
        if not ioc_data:
            return None
        ioc_data["url"] = expanded_url

    target_value = ioc_data["ip"] if ioc_data["ip"] else ioc_data["domain"]
    defang_source = ioc_data["email"] if ioc_data["type"] == "EMAIL" else (ioc_data["url"] if ioc_data["url"] else target_value)
    defanged_value = defang_url(defang_source)

    whois_data = {"creation_date": "N/A", "domain_age_days": "N/A", "registrar": "N/A", "error": None}
    if ioc_data["domain"]:
        whois_info = get_whois_info(ioc_data["domain"])
        if whois_info:
            whois_data = whois_info

    vt_results = check_virustotal(ioc_data["type"], target_value)

    report_data = {
        "original_input": user_input,
        "ioc_type": ioc_data["type"],
        "expanded_url": ioc_data["url"],
        "domain": ioc_data["domain"],
        "ip": ioc_data["ip"],
        "email": ioc_data["email"],
        "defanged_ioc": defanged_value,
        "whois_created": whois_data["creation_date"],
        "whois_age_days": whois_data["domain_age_days"],
        "whois_registrar": whois_data["registrar"],
        "whois_error": whois_data.get("error"),
        "vt_error": vt_results.get("error"),
        "vt_malicious": vt_results.get("malicious", 0),
        "vt_suspicious": vt_results.get("suspicious", 0),
        "vt_harmless": vt_results.get("harmless", 0),
        "vt_detection_ratio": vt_results.get("detection_ratio", "0/0"),
        "vt_detection_confidence": vt_results.get("detection_confidence", "0%"),
        "risk_score": vt_results.get("risk_score", "UNKNOWN"),
        "risk_color": vt_results.get("risk_color", "grey"),
        "timestamp": datetime.now().isoformat()
    }
    return report_data
