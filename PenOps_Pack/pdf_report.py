"""
Module  : pdf_report.py
Version : 1.5
Description : Générateur de rapport PenOps consolidé.
              Récupère les données de TOUS les outils (Scan, OSINT, Web, Crack).

UPDATES v1.5 (refonte esthétique) :
  - Page de garde immersive (fond sombre + bandes accent + classification)
  - Tableau de bord exécutif (KPI cards) après la cover
  - Sections numérotées (01., 02., …) avec en-tête plus marqué
  - Badges colorés (sévérité CVSS, statut Web, statut Crack/Pwned)
  - Footer paginé sur toutes les pages
  - Typographie revue (leading, padding cellules, hiérarchie titres)
"""

import os
import datetime
from html                        import escape as _html_escape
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
C_BG_DEEP   = colors.HexColor("#070B12")
C_ACCENT    = colors.HexColor("#00D4FF")
C_ACCENT_2  = colors.HexColor("#7C4DFF")
C_CRITICAL  = colors.HexColor("#FF4444")
C_HIGH      = colors.HexColor("#FF8C00")
C_MEDIUM    = colors.HexColor("#FFD700")
C_LOW       = colors.HexColor("#00C853")
C_INFO      = colors.HexColor("#64B5F6")
C_WHITE     = colors.white
C_DARK_ROW  = colors.HexColor("#1A2233")
C_LIGHT_ROW = colors.HexColor("#F4F7FB")
C_HEADER_BG = colors.HexColor("#1E3A5F")
C_HEADER_2  = colors.HexColor("#102A47")
C_TEXT      = colors.HexColor("#1A1A2E")
C_SUBTEXT   = colors.HexColor("#5A6473")
C_MUTED     = colors.HexColor("#8A94A6")
C_BORDER    = colors.HexColor("#D8DEE7")
C_CARD_BG   = colors.HexColor("#FFFFFF")
C_CARD_TINT = colors.HexColor("#EEF3F9")


# ── Helpers ────────────────────────────────────────────────────────────────
def _safe_str(val, default="—", maxlen=None) -> str:
    """Convertit n'importe quelle valeur en str propre, jamais None."""
    s = str(val).strip() if val is not None else default
    if s in ("None", "", "null"):
        s = default
    if maxlen and len(s) > maxlen:
        s = s[:maxlen] + "…"
    return s

def _esc(val, default="—", maxlen=None) -> str:
    """Comme _safe_str mais échappe le HTML (sécurise les Paragraph)."""
    return _html_escape(_safe_str(val, default=default, maxlen=maxlen), quote=True)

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

def _cvss_label(score: float) -> str:
    if score >= 9.0: return "CRITICAL"
    if score >= 7.0: return "HIGH"
    if score >= 4.0: return "MEDIUM"
    if score >  0.0: return "LOW"
    return "INFO"


class _PageTemplate:
    """Décor canvas : cover fond sombre (page 1) + header/footer (page 2+)."""

    def __init__(self, target: str, date_str: str):
        self.target   = target
        self.date_str = date_str

    def on_page(self, canvas, doc):
        canvas.saveState()
        if doc.page == 1:
            self._draw_cover(canvas)
        else:
            self._draw_header(canvas)
            self._draw_footer(canvas)
        canvas.restoreState()

    # --- Cover ------------------------------------------------------------
    def _draw_cover(self, canvas):
        w, h = A4

        # Fond sombre intégral
        canvas.setFillColor(C_BG)
        canvas.rect(0, 0, w, h, fill=1, stroke=0)

        # Bandes accent top
        canvas.setFillColor(C_ACCENT)
        canvas.rect(0, h - 0.35 * cm, w, 0.35 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_ACCENT_2)
        canvas.rect(0, h - 0.55 * cm, w * 0.45, 0.18 * cm, fill=1, stroke=0)

        # Bande sombre mate au centre (faux relief)
        canvas.setFillColor(C_BG_DEEP)
        canvas.rect(0, h * 0.35, w, h * 0.30, fill=1, stroke=0)

        # Lignes décoratives latérales
        canvas.setStrokeColor(C_ACCENT)
        canvas.setLineWidth(0.4)
        canvas.line(1.2 * cm, h * 0.30, 1.2 * cm, h * 0.70)
        canvas.line(w - 1.2 * cm, h * 0.30, w - 1.2 * cm, h * 0.70)

        # Tag CONFIDENTIAL (haut droit)
        canvas.setFillColor(C_CRITICAL)
        canvas.rect(w - 4.6 * cm, h - 1.6 * cm, 3.2 * cm, 0.55 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawCentredString(w - 3.0 * cm, h - 1.4 * cm, "CONFIDENTIAL")

        # Code rapport (haut gauche)
        canvas.setFillColor(C_ACCENT)
        canvas.setFont("Helvetica-Bold", 8)
        ref = datetime.datetime.now().strftime("PEN-%Y%m%d-%H%M")
        canvas.drawString(1.4 * cm, h - 1.4 * cm, f"REF · {ref}")

        # Bandes accent bottom
        canvas.setFillColor(C_ACCENT_2)
        canvas.rect(w * 0.55, 0.37 * cm, w * 0.45, 0.18 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_ACCENT)
        canvas.rect(0, 0, w, 0.35 * cm, fill=1, stroke=0)

        # Mention bas de page
        canvas.setFillColor(C_MUTED)
        canvas.setFont("Helvetica", 7)
        canvas.drawCentredString(
            w / 2, 0.95 * cm,
            "Document à diffusion restreinte — usage interne uniquement"
        )

    # --- Header / Footer pages internes ----------------------------------
    def _draw_header(self, canvas):
        w, h = A4
        canvas.setFillColor(C_HEADER_BG)
        canvas.rect(0, h - 1.1 * cm, w, 1.1 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_ACCENT)
        canvas.rect(0, h - 1.15 * cm, w, 0.06 * cm, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(C_ACCENT)
        canvas.drawString(1 * cm, h - 0.73 * cm, "PenOps v2")
        canvas.setFillColor(C_MUTED)
        canvas.drawString(2.55 * cm, h - 0.73 * cm, "·")
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(2.85 * cm, h - 0.73 * cm, "Security Report")
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawRightString(w - 1 * cm, h - 0.73 * cm, f"Target · {self.target}")

    def _draw_footer(self, canvas):
        w, _ = A4
        canvas.setStrokeColor(C_BORDER)
        canvas.setLineWidth(0.4)
        canvas.line(1.5 * cm, 1.1 * cm, w - 1.5 * cm, 1.1 * cm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(C_MUTED)
        canvas.drawString(1.5 * cm, 0.65 * cm, f"PenOps · {self.date_str}")
        canvas.drawCentredString(w / 2, 0.65 * cm, "CONFIDENTIAL")
        canvas.setFillColor(C_HEADER_BG)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawRightString(w - 1.5 * cm, 0.65 * cm, f"Page {canvas.getPageNumber()}")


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
            # Post-exploitation
            "exploit": None,
            "privesc": None,
            "collect": None,
        }
        self._styles = self._build_styles()
        self._section_idx = 0

    # ── Setters ────────────────────────────────────────────────────────────
    def add_network_scan(self, res): self.data["network"] = res; return self
    def add_port_scan(self, res):    self.data["ports"]   = res; return self
    def add_shodan_osint(self, res): self.data["shodan"]  = res; return self
    def add_pass_check(self, res):   self.data["pass"]    = res; return self
    def add_url_enum(self, res):     self.data["url"]     = res; return self
    def add_web_scan(self, res):     self.data["web"]     = res; return self
    def add_crack_res(self, res):    self.data["crack"]   = res; return self
    def add_vuln_scan(self, res):    self.data["vuln"]    = res; return self
    def add_postex_exploit(self, res): self.data["exploit"] = res; return self
    def add_postex_privesc(self, res): self.data["privesc"] = res; return self
    def add_postex_collect(self, res): self.data["collect"] = res; return self

    # ── Build principal ────────────────────────────────────────────────────
    def build(self) -> str:
        os.makedirs(os.path.dirname(os.path.abspath(self.output_path)), exist_ok=True)
        doc = SimpleDocTemplate(
            self.output_path, pagesize=A4,
            leftMargin=1.5*cm, rightMargin=1.5*cm,
            topMargin=1.8*cm, bottomMargin=1.6*cm,
            title=f"PenOps Report — {self.target}",
            author=self.operator,
        )
        tpl   = _PageTemplate(self.target, self.date_str)
        story = self._build_cover()
        story.append(PageBreak())

        story += self._build_dashboard()

        if self.data["network"]: story += self._build_network_section()
        if self.data["shodan"]:  story += self._build_shodan_section()
        if self.data["ports"]:   story += self._build_port_section()
        if self.data["vuln"]:    story += self._build_vuln_section()
        if self.data["web"]:     story += self._build_web_section()
        if self.data["url"]:     story += self._build_url_section()
        if self.data["pass"]:    story += self._build_pass_section()
        if self.data["crack"]:   story += self._build_crack_section()
        if self.data["exploit"]: story += self._build_postex_exploit_section()
        if self.data["privesc"]: story += self._build_postex_privesc_section()
        if self.data["collect"]: story += self._build_postex_collect_section()

        doc.build(story, onFirstPage=tpl.on_page, onLaterPages=tpl.on_page)
        return self.output_path

    # ── Cover ──────────────────────────────────────────────────────────────
    def _build_cover(self) -> List[Any]:
        S = self._styles
        return [
            Spacer(1, 5.8 * cm),
            Paragraph("// PENOPS SECURITY",                S["cover_super"]),
            Spacer(1, 0.2 * cm),
            Paragraph("RAPPORT<br/>CONSOLIDÉ",             S["cover_title"]),
            Spacer(1, 0.4 * cm),
            HRFlowable(width="35%", thickness=2, color=C_ACCENT,
                       hAlign="CENTER", spaceAfter=0.6*cm),
            Paragraph(_html_escape(self.target.upper()),   S["cover_target"]),
            Spacer(1, 1.4 * cm),
            Paragraph("OPÉRATEUR",                         S["cover_label"]),
            Paragraph(_html_escape(self.operator),         S["cover_value"]),
            Spacer(1, 0.4 * cm),
            Paragraph("DATE D'AUDIT",                      S["cover_label"]),
            Paragraph(self.date_str,                       S["cover_value"]),
        ]

    # ── Dashboard exécutif ─────────────────────────────────────────────────
    def _build_dashboard(self) -> List[Any]:
        S = self._styles
        cards = self._collect_kpis()
        if not cards:
            return []

        items = [self._section_title("SYNTHÈSE EXÉCUTIVE")]
        items.append(Paragraph(
            "Vue d'ensemble des résultats agrégés sur l'ensemble des phases d'audit.",
            S["intro"]
        ))
        items.append(Spacer(1, 0.3 * cm))

        # Construit une grille 3 colonnes
        rows: List[List[Any]] = []
        line: List[Any] = []
        for card in cards:
            line.append(self._build_kpi_card(*card))
            if len(line) == 3:
                rows.append(line)
                line = []
        if line:
            while len(line) < 3:
                line.append("")  # cellules vides pour aligner
            rows.append(line)

        col_w = (18.6 / 3) * cm
        grid = Table(rows, colWidths=[col_w] * 3, hAlign="LEFT")
        grid.setStyle(TableStyle([
            ("VALIGN",      (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING",(0, 0), (-1, -1), 4),
            ("TOPPADDING",  (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
        ]))
        items.append(grid)
        items.append(Spacer(1, 0.4 * cm))
        return items

    def _collect_kpis(self) -> List:
        """Liste de tuples (label, value, accent)."""
        S = self._styles
        out = []

        if self.data["network"] is not None:
            out.append(("HÔTES DÉTECTÉS", str(len(self.data["network"])), C_INFO))

        if self.data["ports"] is not None:
            out.append(("PORTS OUVERTS", str(len(self.data["ports"])), C_ACCENT))

        if self.data["vuln"]:
            total = sum(len(v.get("cves", [])) for v in self.data["vuln"])
            crit  = sum(
                1 for v in self.data["vuln"]
                  for c in v.get("cves", [])
                  if _safe_float(c.get("cvss")) >= 9.0
            )
            out.append(("CVE TROUVÉES", str(total), C_HIGH))
            out.append(("CVE CRITIQUES", str(crit),
                        C_CRITICAL if crit else C_LOW))

        if self.data["web"]:
            tv = self.data["web"].get("total_vulns", 0) or 0
            out.append(("WEB VULNS", str(tv),
                        C_CRITICAL if tv else C_LOW))

        if self.data["url"]:
            fc = self.data["url"].get("found_count", 0) or 0
            out.append(("URLS DÉCOUVERTES", str(fc), C_INFO))

        if self.data["shodan"]:
            ports = self.data["shodan"].get("ports") or []
            out.append(("PORTS SHODAN", str(len(ports)), C_ACCENT_2))

        if self.data["pass"]:
            pwned = self.data["pass"].get("pwned")
            out.append(("PWD COMPROMIS",
                        "OUI" if pwned else "NON",
                        C_CRITICAL if pwned else C_LOW))

        if self.data["crack"]:
            ok = self.data["crack"].get("status") == "SUCCESS"
            out.append(("HASH CRACKING",
                        "RÉUSSI" if ok else "ÉCHEC",
                        C_LOW if ok else C_CRITICAL))

        return out

    def _build_kpi_card(self, label: str, value: str, accent) -> Table:
        """Carte KPI : barre accent en haut + label + valeur."""
        S = self._styles
        inner = [
            [Paragraph(f"<b>{label}</b>", S["kpi_label"])],
            [Paragraph(value, S["kpi_value"])],
        ]
        t = Table(inner, colWidths=[5.8 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, -1), C_CARD_BG),
            ("LINEABOVE",    (0, 0), (-1, 0), 3, accent),
            ("BOX",          (0, 0), (-1, -1), 0.4, C_BORDER),
            ("LEFTPADDING",  (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING",   (0, 0), (0, 0), 8),
            ("BOTTOMPADDING",(0, 0), (0, 0), 2),
            ("TOPPADDING",   (0, 1), (0, 1), 0),
            ("BOTTOMPADDING",(0, 1), (0, 1), 10),
        ]))
        return t

    # ── Section : Réseau ARP ───────────────────────────────────────────────
    def _build_network_section(self) -> List[Any]:
        items = [self._section_title("SCAN RÉSEAU (ARP Discovery)")]
        items.append(Paragraph(
            f"<b>{len(self.data['network'])}</b> hôte(s) détecté(s) sur le réseau local.",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.2 * cm))

        rows  = [["IP Address", "MAC Address", "Hostname", "Vendor"]]
        for host in self.data["network"]:
            rows.append([
                _safe_str(host.get("ip")),
                _safe_str(host.get("mac")),
                _safe_str(host.get("hostname")),
                _safe_str(host.get("vendor")),
            ])
        t = Table(rows, colWidths=[4*cm, 5*cm, 5*cm, 4.6*cm], repeatRows=1)
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ── Section : Shodan OSINT ─────────────────────────────────────────────
    def _build_shodan_section(self) -> List[Any]:
        items = [self._section_title("OSINT — SHODAN")]
        d     = self.data["shodan"]

        raw_ports = d.get("ports") or []
        ports_str = ", ".join(str(p) for p in sorted(raw_ports)) if raw_ports else "—"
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
        t = Table(meta_rows, colWidths=[4.5*cm, 14.1*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (0, -1), C_HEADER_BG),
            ("TEXTCOLOR",    (0, 0), (0, -1), C_WHITE),
            ("FONTNAME",     (0, 0), (0, -1), "Helvetica-Bold"),
            ("BOX",          (0, 0), (-1, -1), 0.4, C_BORDER),
            ("LINEBELOW",    (0, 0), (-1, -2), 0.3, C_BORDER),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (1, 0), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("LEFTPADDING",  (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING",   (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 6),
            ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
        ]))
        items.append(t)
        return items

    # ── Section : Ports ────────────────────────────────────────────────────
    def _build_port_section(self) -> List[Any]:
        items = [self._section_title("PORTS OUVERTS (PortScan)")]
        items.append(Paragraph(
            f"<b>{len(self.data['ports'])}</b> port(s) ouvert(s) découvert(s).",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.2 * cm))

        rows  = [["Port", "Service", "Version / Bannière"]]
        for p in self.data["ports"]:
            version = p.get("version")
            banner  = p.get("banner") or ""
            display = _safe_str(version) if version else _safe_str(banner, maxlen=70)
            rows.append([
                str(p.get("port", "?")),
                _safe_str(p.get("service")),
                display,
            ])
        t = Table(rows, colWidths=[2.2*cm, 4*cm, 12.4*cm], repeatRows=1)
        ts = self._table_style()
        ts.add("ALIGN", (0, 1), (0, -1), "CENTER")
        ts.add("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold")
        ts.add("TEXTCOLOR", (0, 1), (0, -1), C_HEADER_BG)
        t.setStyle(ts)
        items.append(t)
        return items

    # ── Section : Vulnérabilités CVE ───────────────────────────────────────
    def _build_vuln_section(self) -> List[Any]:
        items = [self._section_title("ANALYSE DES VULNÉRABILITÉS (CVE)")]
        for item in self.data["vuln"]:
            port    = item.get("port", "?")
            service = _esc(item.get("version") or item.get("service"), default="Unknown")
            cves    = item.get("cves", [])

            items.append(Paragraph(
                f"<font color='{C_ACCENT.hexval()}'>▸</font> "
                f"<b>Port {_html_escape(str(port))}</b> &nbsp;·&nbsp; "
                f"<font color='{C_SUBTEXT.hexval()}'>{service}</font>",
                self._styles["subsection"]
            ))

            if not cves:
                if item.get("search_term"):
                    label = "Aucune CVE trouvée"
                else:
                    label = f"Non analysé ({_esc(item.get('skip_reason'), default='?')})"
                items.append(Paragraph(f"<i>{label}</i>", self._styles["body_muted"]))
                items.append(Spacer(1, 0.25 * cm))
                continue

            rows = [["ID CVE", "Sévérité", "Description"]]
            severity_styles: List = []
            for idx, cve in enumerate(cves[:8], start=1):
                raw_cvss = cve.get("cvss")
                score    = _safe_float(raw_cvss)
                col      = _cvss_color(score)
                label    = _cvss_label(score)

                cvss_display = "N/A" if raw_cvss in (None, "N/A", "") else f"{score:.1f}"
                pill = Paragraph(
                    f"<para align='center'><b>{cvss_display}</b><br/>"
                    f"<font size='6'>{label}</font></para>",
                    self._styles["pill"]
                )
                cve_id = Paragraph(
                    f"<b>{_esc(cve.get('id'))}</b>",
                    self._styles["body"]
                )
                desc   = Paragraph(
                    _esc(cve.get("summary"), maxlen=160),
                    self._styles["body"]
                )
                rows.append([cve_id, pill, desc])
                severity_styles.append((idx, col))

            t = Table(rows, colWidths=[3.5*cm, 2*cm, 13.1*cm], repeatRows=1)
            ts = self._table_style()
            for row_idx, col in severity_styles:
                ts.add("BACKGROUND", (1, row_idx), (1, row_idx), col)
                ts.add("TEXTCOLOR",  (1, row_idx), (1, row_idx), C_WHITE)
                ts.add("ALIGN",      (1, row_idx), (1, row_idx), "CENTER")
            t.setStyle(ts)
            items.append(t)
            items.append(Spacer(1, 0.4 * cm))

        return items

    # ── Section : Web (XSS / SQLi / SSTI) ─────────────────────────────────
    def _build_web_section(self) -> List[Any]:
        items = [self._section_title("WEB VULNERABILITIES (XSS · SQLi · SSTI)")]
        d     = self.data["web"]
        total = d.get("total_vulns", 0)
        items.append(Paragraph(
            f"Cible &nbsp;·&nbsp; <b>{_esc(d.get('target'))}</b> &nbsp; | &nbsp; "
            f"Total failles &nbsp;·&nbsp; <b>{total}</b>",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.25 * cm))

        summary_rows = [["Type", "Statut", "Failles"]]
        type_cfg = [
            ("xss",  "XSS",   "vulnerabilities_found"),
            ("sqli", "SQLi",  "vulnerabilities"),
            ("ssti", "SSTI",  "vulnerabilities"),
        ]
        status_styles: List = []
        for idx, (key, label, count_key) in enumerate(type_cfg, start=1):
            v      = d.get(key) or {}
            status = v.get("status", "CLEAN")
            count  = v.get(count_key, 0) or 0
            col    = C_CRITICAL if status == "VULNERABLE" else C_LOW
            summary_rows.append([
                label,
                Paragraph(
                    f"<para align='center'><b>{status}</b></para>",
                    self._styles["pill"]
                ),
                str(count),
            ])
            status_styles.append((idx, col))

        t = Table(summary_rows, colWidths=[3*cm, 5*cm, 10.6*cm], repeatRows=1)
        ts = self._table_style()
        ts.add("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold")
        ts.add("ALIGN",    (2, 1), (2, -1), "CENTER")
        for row_idx, col in status_styles:
            ts.add("BACKGROUND", (1, row_idx), (1, row_idx), col)
            ts.add("TEXTCOLOR",  (1, row_idx), (1, row_idx), C_WHITE)
        t.setStyle(ts)
        items.append(t)

        xss = d.get("xss") or {}
        details = xss.get("details") or []
        if details:
            items.append(Spacer(1, 0.4 * cm))
            items.append(Paragraph("Détails XSS détectés", self._styles["subsection"]))
            det_rows = [["URL / Paramètre", "Payload"]]
            for det in details[:20]:
                url_p   = _esc(det.get("url") or det.get("param") or det.get("location"), maxlen=60)
                payload = _esc(det.get("payload") or det.get("vector"), maxlen=90)
                det_rows.append([
                    Paragraph(url_p, self._styles["mono"]),
                    Paragraph(payload, self._styles["mono"]),
                ])
            if len(det_rows) > 1:
                t2 = Table(det_rows, colWidths=[7*cm, 11.6*cm], repeatRows=1)
                t2.setStyle(self._table_style())
                items.append(t2)

        return items

    # ── Section : Password Breach ──────────────────────────────────────────
    def _build_pass_section(self) -> List[Any]:
        items = [self._section_title("PASSWORD BREACH CHECK")]
        d      = self.data["pass"]
        pwned  = bool(d.get("pwned"))
        status = "COMPROMIS" if pwned else "SAIN"
        col    = C_CRITICAL if pwned else C_LOW

        rows = [
            ["Mot de passe testé",
             Paragraph(_esc(d.get("password")), self._styles["mono"])],
            ["Statut",
             Paragraph(
                 f"<para align='center'><b>{status}</b></para>",
                 self._styles["pill"]
             )],
            ["Fuites HIBP", str(d.get("count", 0) or 0)],
        ]
        t = Table(rows, colWidths=[5*cm, 13.6*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (0, -1), C_HEADER_BG),
            ("TEXTCOLOR",    (0, 0), (0, -1), C_WHITE),
            ("FONTNAME",     (0, 0), (0, -1), "Helvetica-Bold"),
            ("BOX",          (0, 0), (-1, -1), 0.4, C_BORDER),
            ("ROWBACKGROUNDS", (1, 0), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("LEFTPADDING",  (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING",   (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
            ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
            # Pill statut
            ("BACKGROUND", (1, 1), (1, 1), col),
            ("TEXTCOLOR",  (1, 1), (1, 1), C_WHITE),
        ]))
        items.append(t)
        return items

    # ── Section : URL Enum ─────────────────────────────────────────────────
    def _build_url_section(self) -> List[Any]:
        items = [self._section_title("DIRBUSTER — CHEMINS DÉCOUVERTS")]
        data  = self.data["url"]
        items.append(Paragraph(
            f"Cible &nbsp;·&nbsp; <b>{_esc(data.get('target'))}</b> &nbsp; | &nbsp; "
            f"Chemins découverts &nbsp;·&nbsp; <b>{data.get('found_count', 0)}</b>",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.25 * cm))

        rows = [["Chemin / URL", "Code HTTP", "Label"]]
        for r in data.get("results", []):
            rows.append([
                Paragraph(_esc(r.get("url"), maxlen=80), self._styles["mono"]),
                str(r.get("status", "?")),
                _safe_str(r.get("label")),
            ])
        if len(rows) > 1:
            t = Table(rows, colWidths=[11*cm, 2.5*cm, 5.1*cm], repeatRows=1)
            ts = self._table_style()
            ts.add("ALIGN", (1, 1), (1, -1), "CENTER")
            ts.add("FONTNAME", (1, 1), (1, -1), "Helvetica-Bold")
            t.setStyle(ts)
            items.append(t)
        return items

    # ── Section : Hash Crack ───────────────────────────────────────────────
    def _build_crack_section(self) -> List[Any]:
        items = [self._section_title("HASH CRACKING")]
        d = self.data["crack"]

        raw_hash = _safe_str(d.get("hash"))
        hash_display = (raw_hash[:38] + "…") if len(raw_hash) > 38 else raw_hash

        status    = _safe_str(d.get("status"))
        plain     = _safe_str(d.get("plain"), default="Non trouvé")
        col_status = C_LOW if status == "SUCCESS" else C_CRITICAL

        rows = [["Hash (tronqué)", "Plaintext", "Résultat"]]
        rows.append([
            Paragraph(_html_escape(hash_display), self._styles["mono"]),
            Paragraph(_html_escape(plain), self._styles["mono_strong"]),
            Paragraph(
                f"<para align='center'><b>{status}</b></para>",
                self._styles["pill"]
            ),
        ])
        t = Table(rows, colWidths=[8*cm, 5*cm, 5.6*cm], repeatRows=1)
        ts = self._table_style()
        ts.add("BACKGROUND", (2, 1), (2, 1), col_status)
        ts.add("TEXTCOLOR",  (2, 1), (2, 1), C_WHITE)
        t.setStyle(ts)
        items.append(t)
        return items

    # ── Section : Exploit Engine ──────────────────────────────────────────────
    def _build_postex_exploit_section(self) -> List[Any]:
        items = [self._section_title("POST-EXPLOITATION — EXPLOIT ENGINE")]
        data  = self.data["exploit"] or []
        items.append(Paragraph(
            f"CVEs analysées &nbsp;·&nbsp; <b>{len(data)}</b>",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.25 * cm))

        rows = [["CVE ID", "CVSS", "Port", "MSF Module", "Notes"]]
        for e in data[:30]:
            msf_mod = e.get("msf", {}).get("module", "—") if e.get("msf") else "—"
            cvss    = str(e.get("cvss", "?"))
            try:
                cvss_f = float(cvss)
            except ValueError:
                cvss_f = 0.0
            rows.append([
                Paragraph(_html_escape(str(e.get("cve_id", "?"))), self._styles["mono"]),
                cvss,
                str(e.get("port", "?")),
                Paragraph(_html_escape(msf_mod[:40]), self._styles["mono"]),
                Paragraph(_html_escape(str(e.get("notes", ""))[:60]), self._styles["body"]),
            ])

        if len(rows) > 1:
            t  = Table(rows, colWidths=[3.8*cm, 1.5*cm, 1.5*cm, 5.5*cm, 6.3*cm], repeatRows=1)
            ts = self._table_style()
            for i, e in enumerate(data[:30], start=1):
                try:
                    cvss_f = float(str(e.get("cvss", 0)))
                except ValueError:
                    cvss_f = 0.0
                col = (C_CRITICAL if cvss_f >= 9 else C_HIGH if cvss_f >= 7
                       else C_MEDIUM if cvss_f >= 4 else C_LOW)
                ts.add("BACKGROUND", (1, i), (1, i), col)
                ts.add("TEXTCOLOR",  (1, i), (1, i), C_WHITE)
                ts.add("FONTNAME",   (1, i), (1, i), "Helvetica-Bold")
            t.setStyle(ts)
            items.append(t)
        return items

    # ── Section : Privesc ─────────────────────────────────────────────────────
    def _build_postex_privesc_section(self) -> List[Any]:
        items = [self._section_title("POST-EXPLOITATION — PRIVILEGE ESCALATION")]
        data  = self.data["privesc"] or []
        items.append(Paragraph(
            f"Vecteurs identifiés &nbsp;·&nbsp; <b>{len(data)}</b>",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.25 * cm))

        _sev_col = {"CRITICAL": C_CRITICAL, "HIGH": C_HIGH, "MEDIUM": C_MEDIUM, "LOW": C_LOW}

        rows = [["Sévérité", "Type", "Détail", "Commande"]]
        for v in data:
            sev = _safe_str(v.get("severity"))
            rows.append([
                Paragraph(f"<para align='center'><b>{sev}</b></para>", self._styles["pill"]),
                Paragraph(_html_escape(_safe_str(v.get("type"))), self._styles["mono"]),
                Paragraph(_html_escape(_safe_str(v.get("detail"))[:80]), self._styles["body"]),
                Paragraph(_html_escape(_safe_str(v.get("command"))[:80]), self._styles["mono"]),
            ])

        if len(rows) > 1:
            t  = Table(rows, colWidths=[2.4*cm, 3.5*cm, 6.5*cm, 6.2*cm], repeatRows=1)
            ts = self._table_style()
            for i, v in enumerate(data, start=1):
                col = _sev_col.get(v.get("severity", "LOW"), C_LOW)
                ts.add("BACKGROUND", (0, i), (0, i), col)
                ts.add("TEXTCOLOR",  (0, i), (0, i), C_WHITE)
            t.setStyle(ts)
            items.append(t)
        return items

    # ── Section : Collecte Loot ───────────────────────────────────────────────
    def _build_postex_collect_section(self) -> List[Any]:
        items = [self._section_title("POST-EXPLOITATION — COLLECTE LOOT")]
        data    = self.data["collect"] or {}
        summary = data.get("summary", {})

        items.append(Paragraph(
            f"Cible &nbsp;·&nbsp; <b>{_esc(summary.get('target', self.target))}</b>"
            f" &nbsp;|&nbsp; Plateforme &nbsp;·&nbsp; <b>{_esc(summary.get('platform','linux'))}</b>"
            f" &nbsp;|&nbsp; Éléments collectés &nbsp;·&nbsp; <b>{len(summary.get('collected',[]))}</b>",
            self._styles["intro"]
        ))
        items.append(Spacer(1, 0.25 * cm))

        _LABELS = {
            "passwd":    "Comptes système (/etc/passwd)",
            "ssh_keys":  "Clé privée SSH",
            "auth_keys": "Clés autorisées (authorized_keys)",
            "crontabs":  "Tâches planifiées (crontab)",
            "hosts":     "Table de nommage (/etc/hosts)",
            "resolv":    "Résolution DNS (/etc/resolv.conf)",
            "mail":      "Boîtes mail détectées",
            "secrets":   "Secrets en clair (passwords, tokens)",
        }

        rows = [["Artefact", "Description", "Taille"]]
        for key in summary.get("collected", []):
            content = data.get(key, "")
            if isinstance(content, list):
                size_str = f"{len(content)} item(s)"
            else:
                size_str = f"{len(str(content))} octets"
            label = _LABELS.get(key, key)
            rows.append([
                Paragraph(_html_escape(key), self._styles["mono"]),
                Paragraph(_html_escape(label), self._styles["body"]),
                size_str,
            ])

        if len(rows) > 1:
            t  = Table(rows, colWidths=[3.5*cm, 11.5*cm, 3.6*cm], repeatRows=1)
            t.setStyle(self._table_style())
            items.append(t)

        # Résumé secrets
        secrets = data.get("secrets", [])
        if secrets:
            items.append(Spacer(1, 0.3 * cm))
            items.append(Paragraph("<b>Secrets détectés en clair</b>", self._styles["subsection"]))
            srows = [["Type", "Valeur"]]
            for s in secrets[:20]:
                srows.append([
                    Paragraph(_html_escape(_safe_str(s.get("type", "secret"))), self._styles["mono"]),
                    Paragraph(_html_escape(_safe_str(s.get("value", ""))[:80]), self._styles["mono"]),
                ])
            st = Table(srows, colWidths=[4*cm, 14.6*cm], repeatRows=1)
            st.setStyle(self._table_style())
            items.append(st)

        return items

    # ── Helpers visuels ─────────────────────────────────────────────────────
    def _section_title(self, text: str) -> KeepTogether:
        self._section_idx += 1
        num = f"{self._section_idx:02d}"
        S   = self._styles
        # Cellule numéro + cellule titre
        inner = Table(
            [[
                Paragraph(num, S["section_num"]),
                Paragraph(text, S["section"]),
            ]],
            colWidths=[1.6 * cm, 17 * cm],
        )
        inner.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), C_ACCENT),
            ("BACKGROUND", (1, 0), (1, 0), C_HEADER_BG),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN",      (0, 0), (0, 0), "CENTER"),
            ("LEFTPADDING",(0, 0), (-1, -1), 10),
            ("RIGHTPADDING",(0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
            ("LINEBELOW",  (0, 0), (-1, 0), 2, C_ACCENT),
        ]))
        return KeepTogether([Spacer(1, 0.55 * cm), inner, Spacer(1, 0.3 * cm)])

    def _table_style(self) -> TableStyle:
        return TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0),  C_HEADER_BG),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  C_WHITE),
            ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, 0),  9),
            ("FONTSIZE",      (0, 1), (-1, -1), 8.5),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("BOX",           (0, 0), (-1, -1), 0.5, C_BORDER),
            ("LINEBELOW",     (0, 0), (-1, 0),  1, C_ACCENT),
            ("INNERGRID",     (0, 1), (-1, -1), 0.25, C_BORDER),
            ("ALIGN",         (0, 0), (-1, -1), "LEFT"),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING",   (0, 0), (-1, -1), 7),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 7),
            ("TOPPADDING",    (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ])

    def _build_styles(self) -> Dict[str, ParagraphStyle]:
        base = getSampleStyleSheet()
        def ps(name, **kw):
            return ParagraphStyle(name, parent=base["Normal"], **kw)
        return {
            "cover_super"  : ps("cover_super",  fontSize=11, textColor=C_ACCENT,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                tracking=2),
            "cover_title"  : ps("cover_title",  fontSize=42, textColor=C_WHITE,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                leading=46),
            "cover_target" : ps("cover_target", fontSize=14, alignment=TA_CENTER,
                                textColor=C_ACCENT, fontName="Helvetica-Bold",
                                spaceBefore=4),
            "cover_label"  : ps("cover_label",  fontSize=8, alignment=TA_CENTER,
                                textColor=C_MUTED, fontName="Helvetica-Bold"),
            "cover_value"  : ps("cover_value",  fontSize=11, alignment=TA_CENTER,
                                textColor=C_WHITE, fontName="Helvetica"),
            "section"      : ps("section",      fontSize=12, textColor=C_WHITE,
                                fontName="Helvetica-Bold", leading=14),
            "section_num"  : ps("section_num",  fontSize=14, textColor=C_HEADER_BG,
                                alignment=TA_CENTER, fontName="Helvetica-Bold"),
            "subsection"   : ps("subsection",   fontSize=10, textColor=C_TEXT,
                                fontName="Helvetica-Bold", leading=14,
                                spaceBefore=6, spaceAfter=4),
            "intro"        : ps("intro",        fontSize=9.5, leading=13,
                                textColor=C_SUBTEXT),
            "body"         : ps("body",         fontSize=9, leading=12,
                                textColor=C_TEXT),
            "body_muted"   : ps("body_muted",   fontSize=9, leading=12,
                                textColor=C_MUTED),
            "body_center"  : ps("body_center",  fontSize=10, alignment=TA_CENTER,
                                textColor=C_SUBTEXT),
            "mono"         : ps("mono",         fontSize=8, leading=11,
                                fontName="Courier", textColor=C_TEXT),
            "mono_strong"  : ps("mono_strong",  fontSize=9, leading=11,
                                fontName="Courier-Bold", textColor=C_TEXT),
            "pill"         : ps("pill",         fontSize=9, leading=10,
                                fontName="Helvetica-Bold", textColor=C_WHITE,
                                alignment=TA_CENTER),
            "kpi_label"    : ps("kpi_label",    fontSize=7.5, textColor=C_MUTED,
                                fontName="Helvetica-Bold", leading=10,
                                alignment=TA_LEFT),
            "kpi_value"    : ps("kpi_value",    fontSize=22, textColor=C_HEADER_BG,
                                fontName="Helvetica-Bold", leading=24,
                                alignment=TA_LEFT),
        }
