import glob
import json
import sys

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ioc_core import VT_API_KEY, run_full_triage, save_artifacts
from recon_core import run_recon, save_recon_report

RISK_COLORS = {
    "HIGH": "#ff3b5c",
    "MEDIUM": "#ffb347",
    "LOW": "#00ff9c",
    "UNKNOWN": "#7c8a8a",
}

STYLESHEET = """
* {
    font-family: 'Cascadia Mono', 'Consolas', 'Courier New', monospace;
}
QMainWindow, QWidget {
    background-color: #0b0f10;
    color: #d7e0e0;
}
QLabel#Banner {
    color: #00ff9c;
    font-size: 20px;
    font-weight: bold;
}
QLabel#Subtitle {
    color: #22d3ee;
    font-size: 11px;
}
QLineEdit {
    background-color: #10161a;
    border: 1px solid #1f2a2e;
    border-radius: 6px;
    padding: 8px;
    color: #d7e0e0;
    font-size: 13px;
}
QLineEdit:focus {
    border: 1px solid #00ff9c;
}
QPushButton {
    background-color: #10161a;
    border: 1px solid #00ff9c;
    border-radius: 6px;
    color: #00ff9c;
    padding: 8px 18px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #123128;
}
QPushButton:disabled {
    border: 1px solid #3a4448;
    color: #3a4448;
}
QGroupBox {
    border: 1px solid #1f2a2e;
    border-radius: 8px;
    margin-top: 14px;
    padding: 10px;
    font-weight: bold;
    color: #22d3ee;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
}
QListWidget {
    background-color: #10161a;
    border: 1px solid #1f2a2e;
    border-radius: 6px;
    color: #d7e0e0;
}
QListWidget::item {
    padding: 8px;
    border-bottom: 1px solid #1a2226;
}
QListWidget::item:selected {
    background-color: #123128;
    color: #00ff9c;
}
QStatusBar {
    background-color: #10161a;
    color: #7c8a8a;
    border-top: 1px solid #1f2a2e;
}
QScrollArea {
    border: none;
}
QLabel.metric-key {
    color: #7c8a8a;
}
QLabel.metric-val {
    color: #d7e0e0;
    font-weight: bold;
}
"""

class AnalysisWorker(QThread):
    """
    Executa o pipeline de triagem (WHOIS + VirusTotal, ambos bloqueantes
    via rede) numa thread separada para não congelar a interface gráfica.
    """
    finished_ok = Signal(dict)
    finished_error = Signal(str)

    def __init__(self, user_input: str):
        super().__init__()
        self.user_input = user_input

    def run(self):
        try:
            result = run_full_triage(self.user_input)
        except Exception as e:
            self.finished_error.emit(str(e))
            return
        if result is None:
            self.finished_error.emit("Entrada sintaticamente inválida ou IoC malformado.")
        else:
            self.finished_ok.emit(result)

class ReconWorker(QThread):
    """
    Executa o pipeline de reconhecimento de superfície de ataque (crt.sh +
    brute-force DNS + varredura de portas) numa thread separada. Pode levar
    de dezenas de segundos a poucos minutos dependendo do domínio.
    """
    progress = Signal(str)
    finished_ok = Signal(str, list)
    finished_error = Signal(str)

    def __init__(self, domain: str):
        super().__init__()
        self.domain = domain

    def run(self):
        try:
            results = run_recon(self.domain, progress_callback=self.progress.emit)
        except Exception as e:
            self.finished_error.emit(str(e))
            return
        self.finished_ok.emit(self.domain, results)

def metric_row(layout: QGridLayout, row: int, key: str, value: str):
    key_label = QLabel(key)
    key_label.setProperty("class", "metric-key")
    val_label = QLabel(str(value))
    val_label.setProperty("class", "metric-val")
    val_label.setWordWrap(True)
    layout.addWidget(key_label, row, 0)
    layout.addWidget(val_label, row, 1)

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("S.O.C. IOC Triage Automator")
        self.resize(1100, 680)
        self.worker = None
        self.recon_worker = None
        self._build_ui()
        self._load_history()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        banner = QLabel("◢◤ S.O.C. IOC TRIAGE AUTOMATOR ◥◣")
        banner.setObjectName("Banner")
        subtitle = QLabel("Threat Intelligence & Automated IOC Triage Engine  ·  VirusTotal · WHOIS")
        subtitle.setObjectName("Subtitle")
        root.addWidget(banner)
        root.addWidget(subtitle)

        input_row = QHBoxLayout()
        self.input_field = QLineEdit()
        self.input_field.setPlaceholderText("Insira o IoC para triagem (URL, Domínio, IP ou E-mail)...")
        self.input_field.returnPressed.connect(self.on_analyze_clicked)
        self.analyze_btn = QPushButton("ANALISAR")
        self.analyze_btn.clicked.connect(self.on_analyze_clicked)
        self.recon_btn = QPushButton("RECON")
        self.recon_btn.setToolTip("Mapeia subdomínios, IPs e portas abertas do domínio informado.\nUse apenas em alvos que você tem autorização para testar.")
        self.recon_btn.clicked.connect(self.on_recon_clicked)
        input_row.addWidget(self.input_field)
        input_row.addWidget(self.analyze_btn)
        input_row.addWidget(self.recon_btn)
        root.addLayout(input_row)

        splitter = QSplitter(Qt.Horizontal)
        root.addWidget(splitter, stretch=1)

        history_container = QWidget()
        history_layout = QVBoxLayout(history_container)
        history_layout.setContentsMargins(0, 0, 0, 0)
        history_label = QLabel("HISTÓRICO DE ANÁLISES")
        history_label.setObjectName("Subtitle")
        self.history_list = QListWidget()
        self.history_list.itemClicked.connect(self.on_history_item_clicked)
        history_layout.addWidget(history_label)
        history_layout.addWidget(self.history_list)
        splitter.addWidget(history_container)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        self.detail_widget = QWidget()
        self.detail_layout = QVBoxLayout(self.detail_widget)
        self.detail_layout.setAlignment(Qt.AlignTop)
        scroll.setWidget(self.detail_widget)
        splitter.addWidget(scroll)
        splitter.setSizes([300, 800])

        self._build_detail_placeholder()

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        vt_state = "ONLINE" if VT_API_KEY else "OFFLINE (chave ausente)"
        self.vt_status_label = QLabel(f"VirusTotal: {vt_state}")
        self.status_bar.addPermanentWidget(self.vt_status_label)
        self.status_bar.showMessage("Pronto.")

    def _build_detail_placeholder(self):
        self._clear_detail()
        placeholder = QLabel("Nenhuma análise selecionada.\nInsira um IoC acima para começar.")
        placeholder.setAlignment(Qt.AlignCenter)
        placeholder.setStyleSheet("color: #3a4448; font-size: 14px; padding: 60px;")
        self.detail_layout.addWidget(placeholder)

    def _clear_detail(self):
        while self.detail_layout.count():
            child = self.detail_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

    def on_analyze_clicked(self):
        user_input = self.input_field.text().strip()
        if not user_input:
            return
        self._set_inputs_enabled(False)
        self.status_bar.showMessage(f"Consultando WHOIS e VirusTotal para '{user_input}'...")

        self.worker = AnalysisWorker(user_input)
        self.worker.finished_ok.connect(self.on_analysis_done)
        self.worker.finished_error.connect(self.on_analysis_error)
        self.worker.start()

    def on_analysis_error(self, message: str):
        self.status_bar.showMessage(f"Erro: {message}", 6000)
        self._reset_input()

    def on_analysis_done(self, report_data: dict):
        txt_path, json_path = save_artifacts(report_data)
        self._render_detail(report_data)
        self._add_history_item(report_data)
        self.status_bar.showMessage(f"Evidências arquivadas: {txt_path} e {json_path}", 8000)
        self._reset_input()

    def on_recon_clicked(self):
        domain = self.input_field.text().strip()
        if not domain:
            return
        confirm = QMessageBox.question(
            self,
            "Confirmar Reconhecimento Ativo",
            f"Isso vai enumerar subdomínios e varrer portas comuns em hosts de '{domain}' "
            "com conexões TCP diretas.\n\n"
            "Só prossiga se você tem autorização explícita para testar este alvo "
            "(escopo de bug bounty ou contrato de pentest assinado).\n\n"
            "Continuar?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return

        self._set_inputs_enabled(False)
        self.status_bar.showMessage(f"Iniciando reconhecimento de '{domain}'...")

        self.recon_worker = ReconWorker(domain)
        self.recon_worker.progress.connect(lambda msg: self.status_bar.showMessage(msg))
        self.recon_worker.finished_ok.connect(self.on_recon_done)
        self.recon_worker.finished_error.connect(self.on_recon_error)
        self.recon_worker.start()

    def on_recon_error(self, message: str):
        self.status_bar.showMessage(f"Erro no recon: {message}", 6000)
        self._reset_input()

    def on_recon_done(self, domain: str, results: list):
        path = save_recon_report(domain, results)
        self._render_recon_results(domain, results)
        self.status_bar.showMessage(f"Recon concluído: {len(results)} subdomínios. Evidências: {path}", 10000)
        self._reset_input()

    def _set_inputs_enabled(self, enabled: bool):
        self.analyze_btn.setEnabled(enabled)
        self.recon_btn.setEnabled(enabled)
        self.input_field.setEnabled(enabled)

    def _reset_input(self):
        self._set_inputs_enabled(True)
        self.input_field.clear()
        self.input_field.setFocus()

    def _render_detail(self, data: dict):
        self._clear_detail()

        header = QLabel(f"{data.get('ioc_type', '?')}  ·  {data.get('original_input', '')}")
        header.setObjectName("Banner")
        header.setStyleSheet("font-size: 16px;")
        self.detail_layout.addWidget(header)

        defang_row = QHBoxLayout()
        defang_field = QLineEdit(data.get("defanged_ioc", ""))
        defang_field.setReadOnly(True)
        copy_btn = QPushButton("Copiar")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(defang_field.text()))
        defang_row.addWidget(defang_field)
        defang_row.addWidget(copy_btn)
        self.detail_layout.addLayout(defang_row)

        risk = data.get("risk_score", "UNKNOWN")
        color = RISK_COLORS.get(risk, RISK_COLORS["UNKNOWN"])
        risk_banner = QLabel(f"RISK SCORE VERDICT: {risk}")
        risk_banner.setAlignment(Qt.AlignCenter)
        risk_banner.setStyleSheet(
            f"background-color: {color}22; border: 2px solid {color}; color: {color};"
            "border-radius: 8px; font-size: 16px; font-weight: bold; padding: 14px;"
        )
        self.detail_layout.addWidget(risk_banner)

        whois_box = QGroupBox("WHOIS")
        whois_grid = QGridLayout(whois_box)
        if data.get("whois_error"):
            metric_row(whois_grid, 0, "Erro", data["whois_error"])
        else:
            metric_row(whois_grid, 0, "Criado em", data.get("whois_created", "N/A"))
            metric_row(whois_grid, 1, "Idade do domínio (dias)", data.get("whois_age_days", "N/A"))
            metric_row(whois_grid, 2, "Registrar", data.get("whois_registrar", "N/A"))
        self.detail_layout.addWidget(whois_box)

        vt_box = QGroupBox("VirusTotal Reputation")
        vt_grid = QGridLayout(vt_box)
        if data.get("vt_error"):
            metric_row(vt_grid, 0, "Erro", data["vt_error"])
        else:
            metric_row(vt_grid, 0, "Detection Ratio", data.get("vt_detection_ratio", "0/0"))
            metric_row(vt_grid, 1, "Detection Confidence", data.get("vt_detection_confidence", "0%"))
            metric_row(vt_grid, 2, "Malicious Engines", data.get("vt_malicious", 0))
            metric_row(vt_grid, 3, "Suspicious Engines", data.get("vt_suspicious", 0))
        self.detail_layout.addWidget(vt_box)

        if risk in ("HIGH", "MEDIUM"):
            mitre_box = QGroupBox("Potential MITRE ATT&CK Associations (Hypothesis Testing)")
            mitre_layout = QVBoxLayout(mitre_box)
            if data.get("ioc_type") in ("URL", "URL_WITH_IP"):
                mitre_layout.addWidget(QLabel("TA0001 - Initial Access (Possible Phishing or Drive-by Compromise campaign)"))
            mitre_layout.addWidget(QLabel("TA0011 - Command and Control (Potential malicious external callback infrastructure)"))
            self.detail_layout.addWidget(mitre_box)

    def _render_recon_results(self, domain: str, results: list):
        self._clear_detail()

        header = QLabel(f"RECON  ·  {domain}  ·  {len(results)} subdomínio(s) ativo(s)")
        header.setObjectName("Banner")
        header.setStyleSheet("font-size: 16px;")
        self.detail_layout.addWidget(header)

        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for r in results:
            counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        summary = QLabel(
            f"HIGH: {counts['HIGH']}    MEDIUM: {counts['MEDIUM']}    LOW: {counts['LOW']}"
        )
        summary.setStyleSheet("color: #7c8a8a; padding-bottom: 4px;")
        self.detail_layout.addWidget(summary)

        table = QTableWidget(len(results), 4)
        table.setHorizontalHeaderLabels(["Subdomínio", "IP", "Portas Abertas", "Motivo"])
        table.horizontalHeader().setStretchLastSection(True)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectRows)

        for row, r in enumerate(results):
            color = QColor(RISK_COLORS.get(r["severity"], RISK_COLORS["UNKNOWN"]))
            ports_text = ", ".join(f"{p['port']}/{p['service']}" for p in r["open_ports"]) or "—"
            reasons_text = "; ".join(r["reasons"]) or "—"

            sub_item = QTableWidgetItem(f"[{r['severity']}] {r['subdomain']}")
            sub_item.setForeground(Qt.GlobalColor.white)
            sub_item.setData(Qt.UserRole, r)
            ip_item = QTableWidgetItem(r["ip"])
            ports_item = QTableWidgetItem(ports_text)
            reasons_item = QTableWidgetItem(reasons_text)

            for item in (sub_item, ip_item, ports_item, reasons_item):
                item.setForeground(color)

            table.setItem(row, 0, sub_item)
            table.setItem(row, 1, ip_item)
            table.setItem(row, 2, ports_item)
            table.setItem(row, 3, reasons_item)

        table.resizeColumnsToContents()
        table.setMinimumHeight(min(40 * (len(results) + 1), 500))
        table.itemDoubleClicked.connect(self._on_recon_row_activated)
        self.detail_layout.addWidget(table)

        hint = QLabel("Dica: dê duplo clique num subdomínio para rodar a triagem completa (WHOIS + VirusTotal) nele.")
        hint.setStyleSheet("color: #3a4448; padding-top: 6px;")
        self.detail_layout.addWidget(hint)

    def _on_recon_row_activated(self, item: QTableWidgetItem):
        row_data = item.tableWidget().item(item.row(), 0).data(Qt.UserRole)
        if row_data:
            self.input_field.setText(row_data["subdomain"])
            self.on_analyze_clicked()

    def _add_history_item(self, data: dict):
        item = QListWidgetItem(self._history_label(data))
        item.setData(Qt.UserRole, data)
        risk = data.get("risk_score", "UNKNOWN")
        item.setForeground(Qt.GlobalColor.white)
        self.history_list.insertItem(0, item)

    def _history_label(self, data: dict) -> str:
        risk = data.get("risk_score", "UNKNOWN")
        return f"[{risk}] {data.get('original_input', '?')}"

    def on_history_item_clicked(self, item: QListWidgetItem):
        data = item.data(Qt.UserRole)
        if data:
            self._render_detail(data)

    def _load_history(self):
        paths = sorted(glob.glob("reports/*.json"), reverse=True)[:50]
        for path in paths:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                item = QListWidgetItem(self._history_label(data))
                item.setData(Qt.UserRole, data)
                self.history_list.addItem(item)
            except Exception:
                continue

def main():
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLESHEET)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
