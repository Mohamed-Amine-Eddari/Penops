"""
Module  : pdf_report.py
Version : 1.2
Description : Générateur de rapport PenOps consolidé. 
              Récupère les données de TOUS les outils (Scan, OSINT, Web, Crack).
"""

import os
import datetime
from typing import Optional, List, Dict, Any

from reportlab.lib                  import colors
from reportlab.lib.pagesizes        import A4
from reportlab.lib.styles           import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units            import cm
from reportlab.lib.enums            import TA_CENTER, TA_LEFT
from reportlab.platypus             import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)

# ── Palette PenOps ─────────────────────────────────────────────────────────
# Définition des couleurs pour l'identité visuelle du rapport
C_BG        = colors.HexColor("#0D1117") # Fond sombre
C_ACCENT    = colors.HexColor("#00D4FF") # Bleu accentué
C_CRITICAL  = colors.HexColor("#FF4444") # Rouge critique
C_HIGH      = colors.HexColor("#FF8C00") # Orange élevé
C_MEDIUM    = colors.HexColor("#FFD700") # Jaune moyen
C_LOW       = colors.HexColor("#00C853") # Vert faible
C_INFO      = colors.HexColor("#64B5F6") # Bleu info
C_WHITE     = colors.white
C_DARK_ROW  = colors.HexColor("#1A2233")
C_LIGHT_ROW = colors.HexColor("#F0F4F8")
C_HEADER_BG = colors.HexColor("#1E3A5F") # Fond des en-têtes
C_TEXT      = colors.HexColor("#1A1A2E")
C_SUBTEXT   = colors.HexColor("#555555")
C_BORDER    = colors.HexColor("#D0D7DE")

class _PageTemplate:
    """Gestionnaire de mise en page pour les en-têtes et pieds de page sur chaque page."""
    def __init__(self, target: str, date_str: str):
        self.target = target
        self.date_str = date_str
    def on_page(self, canvas, doc):
        """Dessine l'en-tête bleu avec les informations de la cible sur chaque page sauf la première."""
        if doc.page == 1: return
        canvas.saveState()
        w, h = A4
        # Rectangle bleu en haut de page
        canvas.setFillColor(C_HEADER_BG)
        canvas.rect(0, h - 1.1 * cm, w, 1.1 * cm, fill=1, stroke=0)
        # Texte de gauche : Nom du framework
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(C_ACCENT)
        canvas.drawString(1 * cm, h - 0.75 * cm, "PenOps v2  ·  Security Report")
        # Texte de droite : Cible actuelle
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(w - 1 * cm, h - 0.75 * cm, f"Target : {self.target}")
        canvas.restoreState()

class PenOpsReportBuilder:
    """Moteur de construction du rapport PDF consolidé."""
    def __init__(self, target: str, output_path: str, operator: str = "PenOps Operator"):
        self.target = target
        self.output_path = output_path
        self.operator = operator
        self.date_str = datetime.datetime.now().strftime("%d/%m/%Y à %H:%M")
        
        # Stockage centralisé des données récupérées depuis le menu principal
        self.data = {
            "network": None,
            "ports": None,
            "shodan": None,
            "pass": None,
            "url": None,
            "web": None,
            "crack": None,
            "vuln": None
        }
        self._styles = self._build_styles()

    # ── Setters pour alimenter le rapport dynamiquement ───────────────────
    def add_network_scan(self, res): self.data["network"] = res; return self
    def add_port_scan(self, res):    self.data["ports"] = res; return self
    def add_shodan_osint(self, res): self.data["shodan"] = res; return self
    def add_pass_check(self, res):   self.data["pass"] = res; return self
    def add_url_enum(self, res):     self.data["url"] = res; return self
    def add_web_scan(self, res):     self.data["web"] = res; return self
    def add_crack_res(self, res):    self.data["crack"] = res; return self
    def add_vuln_scan(self, res):    self.data["vuln"] = res; return self

    def build(self) -> str:
        """Génère le fichier PDF final en assemblant toutes les sections disponibles."""
        os.makedirs(os.path.dirname(os.path.abspath(self.output_path)), exist_ok=True)
        # Configuration du document (marges, format A4)
        doc = SimpleDocTemplate(self.output_path, pagesize=A4, leftMargin=1.5*cm, rightMargin=1.5*cm, topMargin=1.8*cm, bottomMargin=1.5*cm)
        tpl = _PageTemplate(self.target, self.date_str)
        
        # Construction de la liste d'objets Platypus (le "story")
        story = self._build_cover() # Page de garde
        story.append(PageBreak())
        
        # Ajout conditionnel des sections : seules les données présentes sont affichées
        if self.data["network"]: story += self._build_network_section()
        if self.data["shodan"]:  story += self._build_shodan_section()
        if self.data["ports"]:   story += self._build_port_section()
        if self.data["vuln"]:    story += self._build_vuln_section()
        if self.data["web"]:     story += self._build_web_section()
        if self.data["url"]:     story += self._build_url_section()
        if self.data["pass"]:    story += self._build_pass_section()
        if self.data["crack"]:   story += self._build_crack_section()

        # Rendu final
        doc.build(story, onFirstPage=tpl.on_page, onLaterPages=tpl.on_page)
        return self.output_path

        doc.build(story, onFirstPage=tpl.on_page, onLaterPages=tpl.on_page)
        return self.output_path

    # ══════════════════════════════════════════════════════════════════════
    # SECTIONS DE RENDU (Fidèle à l'esprit v2)
    # ══════════════════════════════════════════════════════════════════════

    def _build_cover(self) -> List[Any]:
        S = self._styles
        return [Spacer(1, 4 * cm), Paragraph("PENOPS SECURITY", S["cover_super"]), Paragraph("RAPPORT CONSOLIDÉ", S["cover_title"]), HRFlowable(width="80%", thickness=2, color=C_ACCENT, spaceAfter=0.5*cm), Paragraph(f"Target: {self.target}", S["cover_target"]), Paragraph(f"Audit généré par {self.operator} le {self.date_str}", S["body_center"])]

    def _build_network_section(self) -> List[Any]:
        items = [self._section_title("SCAN RÉSEAU (ARP Discovery)")]
        rows = [["IP Address", "MAC Address"]]
        for host in self.data["network"]:
            rows.append([host.get("ip"), host.get("mac")])
        t = Table(rows, colWidths=[8*cm, 10*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    def _build_shodan_section(self) -> List[Any]:
        items = [self._section_title("OSINT - SHODAN")]
        d = self.data["shodan"]
        info = f"Org: <b>{d.get('org', 'N/A')}</b> | OS: <b>{d.get('os', 'N/A')}</b> | Ports: <b>{d.get('ports', [])}</b>"
        items.append(Paragraph(info, self._styles["body"]))
        return items

    def _build_port_section(self) -> List[Any]:
        items = [self._section_title("PORTS OUVERTS (PortScan)")]
        rows = [["Port", "Service", "Version"]]
        for p in self.data["ports"]:
            rows.append([str(p.get("port")), p.get("service"), p.get("version")])
        t = Table(rows, colWidths=[3*cm, 5*cm, 10*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    def _build_vuln_section(self) -> List[Any]:
        items = [self._section_title("ANALYSES DES VULNÉRABILITÉS (CVE)")]
        for item in self.data["vuln"]:
            port = item["port"]
            service = item.get("version") or item.get("service") or "Unknown"
            cves = item.get("cves", [])
            
            items.append(Paragraph(f"<b>Port {port}</b> — {service}", self._styles["body"]))
            
            if not cves:
                status = "Aucune CVE critique trouvée" if item.get("search_term") else f"Non analysé ({item.get('skip_reason', '?')})"
                items.append(Paragraph(f"<i>{status}</i>", self._styles["body"]))
                items.append(Spacer(1, 0.2*cm))
                continue
                
            rows = [["ID", "CVSS", "Description"]]
            for cve in cves[:8]: # Limite à 8 par port pour le PDF
                score = 0.0
                try: score = float(cve.get("cvss") or 0)
                except: pass
                
                col = C_CRITICAL if score >= 9.0 else (C_HIGH if score >= 7.0 else (C_MEDIUM if score >= 4.0 else C_LOW))
                cve_id = f"<font color='{col}'><b>{cve.get('id')}</b></font>"
                
                desc = (cve.get("summary") or "N/A")[:120] + "..."
                rows.append([Paragraph(cve_id, self._styles["body"]), str(score), Paragraph(desc, self._styles["body"])])
                
            t = Table(rows, colWidths=[4*cm, 1.5*cm, 12.5*cm])
            t.setStyle(self._table_style())
            items.append(t)
            items.append(Spacer(1, 0.3*cm))
        return items

    def _build_web_section(self) -> List[Any]:
        items = [self._section_title("WEB VULNERABILITIES (XSS, SQLi, SSTI)")]
        d = self.data["web"]
        total = d.get("total_vulns", 0)
        items.append(Paragraph(f"Total de failles critiques : <b>{total}</b>", self._styles["body"]))
        for type_v in ["xss", "sqli", "ssti"]:
            v = d.get(type_v, {})
            status = v.get("status", "CLEAN")
            col = C_CRITICAL if status == "VULNERABLE" else C_LOW
            items.append(Paragraph(f"• {type_v.upper()} : <font color='{col}'>{status}</font>", self._styles["body"]))
        return items

    def _build_pass_section(self) -> List[Any]:
        items = [self._section_title("PASSWORD BREACH CHECK")]
        d = self.data["pass"]
        status = "COMPROMIS" if d.get("pwned") else "SAIN"
        col = C_CRITICAL if d.get("pwned") else C_LOW
        items.append(Paragraph(f"Mot de passe testé : <b>{d.get('password')}</b>", self._styles["body"]))
        items.append(Paragraph(f"Statut : <font color='{col}'><b>{status}</b></font> ({d.get('count', 0)} fuites)", self._styles["body"]))
        return items

    def _build_url_section(self) -> List[Any]:
        items = [self._section_title("DIRBUSTER - CHEMINS TROUVÉS")]
        rows = [["Chemin", "Status"]]
        for r in self.data["url"].get("results", []):
            rows.append([r.get("url"), str(r.get("status"))])
        t = Table(rows, colWidths=[15*cm, 3*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    def _build_crack_section(self) -> List[Any]:
        items = [self._section_title("HASH CRACKING")]
        d = self.data["crack"]
        rows = [["Hash", "Plaintext", "Status"]]
        rows.append([d.get("hash")[:30]+"...", d.get("plain", "N/A"), d.get("status")])
        t = Table(rows, colWidths=[8*cm, 6*cm, 4*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ══════════════════════════════════════════════════════════════════════
    # HELPERS
    # ══════════════════════════════════════════════════════════════════════
    def _section_title(self, text):
        t = Table([[Paragraph(text, self._styles["section"])]], colWidths=[18.6*cm])
        t.setStyle(TableStyle([("BACKGROUND", C_HEADER_BG), ("LINEBELOW", (0,0), (-1,-1), 2, C_ACCENT)]))
        return KeepTogether([Spacer(1, 0.5*cm), t, Spacer(1, 0.2*cm)])

    def _table_style(self):
        return TableStyle([("BACKGROUND", C_HEADER_BG), ("TEXTCOLOR", (0,0), (-1,0), C_WHITE), ("GRID", (0,0), (-1,-1), 0.3, C_BORDER), ("ROWBACKGROUNDS", (0,1), (-1,-1), [C_WHITE, C_LIGHT_ROW]), ("FONTSIZE", (0,0), (-1,-1), 8)])

    def _build_styles(self):
        base = getSampleStyleSheet()
        def ps(name, **kw): return ParagraphStyle(name, parent=base["Normal"], **kw)
        return {
            "cover_super": ps("cover_super", fontSize=14, textColor=C_ACCENT, alignment=TA_CENTER, fontName="Helvetica-Bold"),
            "cover_title": ps("cover_title", fontSize=32, textColor=colors.black, alignment=TA_CENTER, fontName="Helvetica-Bold"),
            "cover_target": ps("cover_target", fontSize=18, alignment=TA_CENTER, spaceBefore=20),
            "body": ps("body", fontSize=10, leading=14),
            "body_center": ps("body_center", fontSize=10, alignment=TA_CENTER, textColor=C_SUBTEXT),
            "section": ps("section", fontSize=12, textColor=C_WHITE, fontName="Helvetica-Bold")
        }
