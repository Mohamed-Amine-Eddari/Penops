"""
Module  : pdf_report.py
Version : 1.4
Description : Générateur de rapport PenOps consolidé.
              Récupère les données de TOUS les outils (Scan, OSINT, Web, Crack).

FIXES v1.4 (alignement codebase) :
  - _build_crack_section   : crash NoneType corrigé (hash/plain peuvent être None)
  - _build_network_section : ajout colonnes hostname + vendor (ignorées en v1.3)
  - _build_port_section    : version None → "—" ; bannière tronquée ajoutée
  - _build_shodan_section  : ports list formatée "80, 443, 22" au lieu de [80,443,22]
  - _build_web_section     : gestion SECURE (SQLi) ≠ VULNERABLE ; détails XSS affichés
  - _build_vuln_section    : CVSS "N/A" string affiché correctement (plus de 0.0 fallback)
"""

import os
import datetime
from typing import Optional, List, Dict, Any

from reportlab.lib               import colors
from reportlab.lib.pagesizes     import A4
from reportlab.lib.styles        import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units         import cm
from reportlab.lib.enums         import TA_CENTER, TA_LEFT
from reportlab.platypus          import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)

# ── Palette PenOps ─────────────────────────────────────────────────────────
C_BG        = colors.HexColor("#0D1117")
C_ACCENT    = colors.HexColor("#00D4FF")
C_CRITICAL  = colors.HexColor("#FF4444")
C_HIGH      = colors.HexColor("#FF8C00")
C_MEDIUM    = colors.HexColor("#FFD700")
C_LOW       = colors.HexColor("#00C853")
C_INFO      = colors.HexColor("#64B5F6")
C_WHITE     = colors.white
C_DARK_ROW  = colors.HexColor("#1A2233")
C_LIGHT_ROW = colors.HexColor("#F0F4F8")
C_HEADER_BG = colors.HexColor("#1E3A5F")
C_TEXT      = colors.HexColor("#1A1A2E")
C_SUBTEXT   = colors.HexColor("#555555")
C_BORDER    = colors.HexColor("#D0D7DE")


# ── Helper de sécurité ─────────────────────────────────────────────────────
def _safe_str(val, default="—", maxlen=None) -> str:
    """Convertit n'importe quelle valeur en str propre, jamais None."""
    s = str(val).strip() if val is not None else default
    if s in ("None", "", "null"):
        s = default
    if maxlen and len(s) > maxlen:
        s = s[:maxlen] + "…"
    return s

def _safe_float(val) -> float:
    """Parse CVSS sans crasher sur 'N/A' ou None."""
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0.0

def _cvss_color(score: float):
    if score >= 9.0: return C_CRITICAL
    if score >= 7.0: return C_HIGH
    if score >= 4.0: return C_MEDIUM
    return C_LOW

def _vuln_status_color(status: str):
    """Retourne la couleur selon le statut (VULNERABLE / SECURE / CLEAN)."""
    return C_CRITICAL if status == "VULNERABLE" else C_LOW


class _PageTemplate:
    def __init__(self, target: str, date_str: str):
        self.target   = target
        self.date_str = date_str

    def on_page(self, canvas, doc):
        if doc.page == 1:
            return
        canvas.saveState()
        w, h = A4
        canvas.setFillColor(C_HEADER_BG)
        canvas.rect(0, h - 1.1 * cm, w, 1.1 * cm, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(C_ACCENT)
        canvas.drawString(1 * cm, h - 0.75 * cm, "PenOps v2  ·  Security Report")
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(w - 1 * cm, h - 0.75 * cm, f"Target : {self.target}")
        canvas.restoreState()


class PenOpsReportBuilder:
    def __init__(self, target: str, output_path: str, operator: str = "PenOps Operator"):
        self.target      = target
        self.output_path = output_path
        self.operator    = operator
        self.date_str    = datetime.datetime.now().strftime("%d/%m/%Y à %H:%M")

        self.data = {
            "network": None,
            "ports"  : None,
            "shodan" : None,
            "pass"   : None,
            "url"    : None,
            "web"    : None,
            "crack"  : None,
            "vuln"   : None,
        }
        self._styles = self._build_styles()

    # ── Setters ────────────────────────────────────────────────────────────
    def add_network_scan(self, res): self.data["network"] = res; return self
    def add_port_scan(self, res):    self.data["ports"]   = res; return self
    def add_shodan_osint(self, res): self.data["shodan"]  = res; return self
    def add_pass_check(self, res):   self.data["pass"]    = res; return self
    def add_url_enum(self, res):     self.data["url"]     = res; return self
    def add_web_scan(self, res):     self.data["web"]     = res; return self
    def add_crack_res(self, res):    self.data["crack"]   = res; return self
    def add_vuln_scan(self, res):    self.data["vuln"]    = res; return self

    # ── Build principal ────────────────────────────────────────────────────
    def build(self) -> str:
        os.makedirs(os.path.dirname(os.path.abspath(self.output_path)), exist_ok=True)
        doc = SimpleDocTemplate(
            self.output_path, pagesize=A4,
            leftMargin=1.5*cm, rightMargin=1.5*cm,
            topMargin=1.8*cm, bottomMargin=1.5*cm,
        )
        tpl   = _PageTemplate(self.target, self.date_str)
        story = self._build_cover()
        story.append(PageBreak())

        if self.data["network"]: story += self._build_network_section()
        if self.data["shodan"]:  story += self._build_shodan_section()
        if self.data["ports"]:   story += self._build_port_section()
        if self.data["vuln"]:    story += self._build_vuln_section()
        if self.data["web"]:     story += self._build_web_section()
        if self.data["url"]:     story += self._build_url_section()
        if self.data["pass"]:    story += self._build_pass_section()
        if self.data["crack"]:   story += self._build_crack_section()

        doc.build(story, onFirstPage=tpl.on_page, onLaterPages=tpl.on_page)
        return self.output_path

    # ── Cover ──────────────────────────────────────────────────────────────
    def _build_cover(self) -> List[Any]:
        S = self._styles
        return [
            Spacer(1, 4 * cm),
            Paragraph("PENOPS SECURITY",                     S["cover_super"]),
            Paragraph("RAPPORT CONSOLIDÉ",                   S["cover_title"]),
            HRFlowable(width="80%", thickness=2, color=C_ACCENT, spaceAfter=0.5*cm),
            Paragraph(f"Target: {self.target}",              S["cover_target"]),
            Paragraph(
                f"Audit généré par {self.operator} le {self.date_str}",
                S["body_center"]
            ),
        ]

    # ── Section : Réseau ARP ───────────────────────────────────────────────
    def _build_network_section(self) -> List[Any]:
        """
        network_scanner.scan() retourne :
          [{"ip": str, "mac": str, "hostname": str, "vendor": str}, ...]
        """
        items = [self._section_title("SCAN RÉSEAU (ARP Discovery)")]
        rows  = [["IP Address", "MAC Address", "Hostname", "Vendor"]]
        for host in self.data["network"]:
            rows.append([
                _safe_str(host.get("ip")),
                _safe_str(host.get("mac")),
                _safe_str(host.get("hostname")),
                _safe_str(host.get("vendor")),
            ])
        t = Table(rows, colWidths=[4*cm, 5*cm, 5*cm, 4.6*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ── Section : Shodan OSINT ─────────────────────────────────────────────
    def _build_shodan_section(self) -> List[Any]:
        """
        shodan_scan.scan_ip() retourne l'objet brut Shodan host dict.
        Clés utiles : org, os, ports (List[int]), country_name, isp, hostnames.
        """
        items = [self._section_title("OSINT - SHODAN")]
        d     = self.data["shodan"]

        # Ports : liste d'entiers → formatée en string lisible
        raw_ports = d.get("ports") or []
        ports_str = ", ".join(str(p) for p in sorted(raw_ports)) if raw_ports else "—"

        # Hostnames (liste ou absent)
        hostnames = d.get("hostnames") or []
        host_str  = ", ".join(hostnames) if hostnames else "—"

        meta_rows = [
            ["Organisation",  _safe_str(d.get("org"))],
            ["Pays",          _safe_str(d.get("country_name"))],
            ["ISP",           _safe_str(d.get("isp"))],
            ["OS",            _safe_str(d.get("os"))],
            ["Hostnames",     host_str],
            ["Ports indexés", ports_str],
        ]
        t = Table(meta_rows, colWidths=[4*cm, 14.6*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), C_HEADER_BG),
            ("TEXTCOLOR",  (0, 0), (0, -1), C_WHITE),
            ("FONTNAME",   (0, 0), (0, -1), "Helvetica-Bold"),
            ("GRID",       (0, 0), (-1, -1), 0.5, C_BORDER),
            ("FONTSIZE",   (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (1, 0), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
        ]))
        items.append(t)
        return items

    # ── Section : Ports ────────────────────────────────────────────────────
    def _build_port_section(self) -> List[Any]:
        """
        port_scanner.scan() retourne :
          [{"port": int, "service": str, "banner": str, "version": str|None}, ...]
        Seuls les ports ouverts sont retournés (pas de champ state).
        """
        items = [self._section_title("PORTS OUVERTS (PortScan)")]
        rows  = [["Port", "Service", "Version / Banner"]]
        for p in self.data["ports"]:
            # version peut être None → on affiche la bannière tronquée en fallback
            version = p.get("version")
            banner  = p.get("banner") or ""
            display = _safe_str(version) if version else _safe_str(banner, maxlen=60)
            rows.append([
                str(p.get("port", "?")),
                _safe_str(p.get("service")),
                display,
            ])
        t = Table(rows, colWidths=[2.5*cm, 4*cm, 12.1*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ── Section : Vulnérabilités CVE ───────────────────────────────────────
    def _build_vuln_section(self) -> List[Any]:
        """
        cve_scan.analyze_target() retourne une liste de dicts :
          [{"port": int, "service": str, "version": str|None,
            "search_term": str|None, "skip_reason": str|None,
            "cves": [{"id": str, "cvss": float|"N/A", "summary": str}, ...]
          }, ...]
        """
        items = [self._section_title("ANALYSES DES VULNÉRABILITÉS (CVE)")]
        for item in self.data["vuln"]:
            port    = item.get("port", "?")
            service = _safe_str(item.get("version") or item.get("service"), default="Unknown")
            cves    = item.get("cves", [])

            items.append(Paragraph(
                f"<b>Port {port}</b> — {service}",
                self._styles["body"]
            ))

            if not cves:
                if item.get("search_term"):
                    label = "Aucune CVE trouvée"
                else:
                    label = f"Non analysé ({_safe_str(item.get('skip_reason'), default='?')})"
                items.append(Paragraph(f"<i>{label}</i>", self._styles["body"]))
                items.append(Spacer(1, 0.2 * cm))
                continue

            rows = [["ID CVE", "CVSS", "Description"]]
            for cve in cves[:8]:
                raw_cvss = cve.get("cvss")
                score    = _safe_float(raw_cvss)
                col      = _cvss_color(score)

                # Affichage CVSS : "N/A" si non numérique, score sinon
                cvss_display = "N/A" if raw_cvss in (None, "N/A", "") else str(score)

                cve_id = Paragraph(
                    f"<font color='{col}'><b>{_safe_str(cve.get('id'))}</b></font>",
                    self._styles["body"]
                )
                desc   = Paragraph(
                    _safe_str(cve.get("summary"), maxlen=130),
                    self._styles["body"]
                )
                rows.append([cve_id, cvss_display, desc])

            t = Table(rows, colWidths=[3.5*cm, 1.5*cm, 13.6*cm])
            t.setStyle(self._table_style())
            items.append(t)
            items.append(Spacer(1, 0.3 * cm))

        return items

    # ── Section : Web (XSS / SQLi / SSTI) ─────────────────────────────────
    def _build_web_section(self) -> List[Any]:
        """
        web_vuln_scanner.scan() retourne :
          {
            "target": str,
            "total_vulns": int,
            "xss":  {"status": "VULNERABLE"|"CLEAN",  "vulnerabilities_found": int, "details": [...]}
            "sqli": {"status": "VULNERABLE"|"SECURE",  "vulnerabilities": int}
            "ssti": {"status": "VULNERABLE"|"CLEAN",   "vulnerabilities": int}
          }
        Note : SQLi utilise "SECURE" (pas "CLEAN") quand propre.
        """
        items = [self._section_title("WEB VULNERABILITIES (XSS, SQLi, SSTI)")]
        d     = self.data["web"]
        total = d.get("total_vulns", 0)
        items.append(Paragraph(
            f"Cible : <b>{_safe_str(d.get('target'))}</b> | "
            f"Total failles détectées : <b>{total}</b>",
            self._styles["body"]
        ))
        items.append(Spacer(1, 0.2 * cm))

        # Résumé par catégorie
        summary_rows = [["Type", "Statut", "Failles"]]
        type_cfg = [
            ("xss",  "XSS",   "vulnerabilities_found"),
            ("sqli", "SQLi",  "vulnerabilities"),
            ("ssti", "SSTI",  "vulnerabilities"),
        ]
        for key, label, count_key in type_cfg:
            v      = d.get(key) or {}
            status = v.get("status", "CLEAN")
            count  = v.get(count_key, 0) or 0
            col    = C_CRITICAL if status == "VULNERABLE" else C_LOW
            summary_rows.append([
                label,
                Paragraph(f"<font color='{col}'><b>{status}</b></font>", self._styles["body"]),
                str(count),
            ])
        t = Table(summary_rows, colWidths=[3*cm, 5*cm, 10.6*cm])
        t.setStyle(self._table_style())
        items.append(t)

        # Détails XSS (payloads / URLs si disponibles)
        xss = d.get("xss") or {}
        details = xss.get("details") or []
        if details:
            items.append(Spacer(1, 0.3 * cm))
            items.append(Paragraph("<b>Détails XSS détectés :</b>", self._styles["body"]))
            det_rows = [["URL / Paramètre", "Payload"]]
            for det in details[:20]:
                url_p   = _safe_str(det.get("url") or det.get("param") or det.get("location"), maxlen=50)
                payload = _safe_str(det.get("payload") or det.get("vector"), maxlen=80)
                det_rows.append([url_p, payload])
            if len(det_rows) > 1:
                t2 = Table(det_rows, colWidths=[7*cm, 11.6*cm])
                t2.setStyle(self._table_style())
                items.append(t2)

        return items

    # ── Section : Password Breach ──────────────────────────────────────────
    def _build_pass_section(self) -> List[Any]:
        """
        passpwnd.check_password() + main.py stocke :
          {"password": str, "count": int, "pwned": bool}
        """
        items = [self._section_title("PASSWORD BREACH CHECK")]
        d      = self.data["pass"]
        status = "COMPROMIS" if d.get("pwned") else "SAIN"
        col    = C_CRITICAL if d.get("pwned") else C_LOW
        items.append(Paragraph(
            f"Mot de passe testé : <b>{_safe_str(d.get('password'))}</b>",
            self._styles["body"]
        ))
        items.append(Paragraph(
            f"Statut : <font color='{col}'><b>{status}</b></font> "
            f"({d.get('count', 0)} fuite(s) HIBP)",
            self._styles["body"]
        ))
        return items

    # ── Section : URL Enum ─────────────────────────────────────────────────
    def _build_url_section(self) -> List[Any]:
        """
        url_enum.scan() → main.py formate :
          {"target": str, "found_count": int,
           "results": [{"url": str, "status": int, "label": str}, ...]}
        """
        items = [self._section_title("DIRBUSTER — CHEMINS TROUVÉS")]
        data  = self.data["url"]
        items.append(Paragraph(
            f"Cible : <b>{_safe_str(data.get('target'))}</b> | "
            f"Chemins découverts : <b>{data.get('found_count', 0)}</b>",
            self._styles["body"]
        ))
        rows = [["Chemin / URL", "Code HTTP", "Label"]]
        for r in data.get("results", []):
            rows.append([
                _safe_str(r.get("url"), maxlen=70),
                str(r.get("status", "?")),
                _safe_str(r.get("label")),
            ])
        if len(rows) > 1:
            t = Table(rows, colWidths=[11*cm, 2.5*cm, 5.1*cm])
            t.setStyle(self._table_style())
            items.append(t)
        return items

    # ── Section : Hash Crack ───────────────────────────────────────────────
    def _build_crack_section(self) -> List[Any]:
        """
        main.py stocke :
          {"hash": str, "plain": str|"N/A", "status": "SUCCESS"|"FAILED"}

        FIX v1.4 : hash ou plain peuvent être None → _safe_str() protège le [:30].
        """
        items = [self._section_title("HASH CRACKING")]
        d = self.data["crack"]

        raw_hash = _safe_str(d.get("hash"))
        hash_display = (raw_hash[:30] + "…") if len(raw_hash) > 30 else raw_hash

        status    = _safe_str(d.get("status"))
        plain     = _safe_str(d.get("plain"), default="Non trouvé")
        col_status = C_LOW if status == "SUCCESS" else C_CRITICAL

        rows = [["Hash (tronqué)", "Plaintext", "Résultat"]]
        rows.append([
            hash_display,
            plain,
            Paragraph(f"<font color='{col_status}'><b>{status}</b></font>", self._styles["body"]),
        ])
        t = Table(rows, colWidths=[8*cm, 5*cm, 5.6*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ── Helpers visuels ─────────────────────────────────────────────────────
    def _section_title(self, text: str) -> KeepTogether:
        t = Table(
            [[Paragraph(text, self._styles["section"])]],
            colWidths=[18.6 * cm]
        )
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), C_HEADER_BG),
            ("LINEBELOW",  (0, 0), (-1, -1), 2, C_ACCENT),
        ]))
        return KeepTogether([Spacer(1, 0.5 * cm), t, Spacer(1, 0.2 * cm)])

    def _table_style(self) -> TableStyle:
        return TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0),  C_HEADER_BG),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  C_WHITE),
            ("GRID",          (0, 0), (-1, -1), 0.5, C_BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("FONTSIZE",      (0, 0), (-1, -1), 8),
            ("ALIGN",         (0, 0), (-1, -1), "LEFT"),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ])

    def _build_styles(self) -> Dict[str, ParagraphStyle]:
        base = getSampleStyleSheet()
        def ps(name, **kw):
            return ParagraphStyle(name, parent=base["Normal"], **kw)
        return {
            "cover_super"  : ps("cover_super",   fontSize=14, textColor=C_ACCENT,
                                alignment=TA_CENTER, fontName="Helvetica-Bold"),
            "cover_title"  : ps("cover_title",   fontSize=32, textColor=colors.black,
                                alignment=TA_CENTER, fontName="Helvetica-Bold"),
            "cover_target" : ps("cover_target",  fontSize=18, alignment=TA_CENTER, spaceBefore=20),
            "body"         : ps("body",          fontSize=10, leading=14),
            "body_center"  : ps("body_center",   fontSize=10, alignment=TA_CENTER, textColor=C_SUBTEXT),
            "section"      : ps("section",       fontSize=12, textColor=C_WHITE, fontName="Helvetica-Bold"),
        }
