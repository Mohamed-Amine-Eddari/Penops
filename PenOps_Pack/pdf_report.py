"""
Module  : pdf_report.py
Version : 2.0
Description : Générateur de rapport PenOps consolidé.
              Récupère les données de TOUS les outils (Scan, OSINT, Web, Crack).
"""

import os
import datetime
from typing import Optional, List, Dict, Any

from reportlab.lib               import colors
from reportlab.lib.pagesizes     import A4
from reportlab.lib.styles        import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units         import cm
from reportlab.lib.enums         import TA_CENTER, TA_LEFT, TA_RIGHT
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
C_COVER_BG  = colors.HexColor("#0D1117")
C_COVER_MID = colors.HexColor("#1A2233")


# ── Helpers ────────────────────────────────────────────────────────────────
def _safe_str(val, default="—", maxlen=None) -> str:
    s = str(val).strip() if val is not None else default
    if s in ("None", "", "null"):
        s = default
    if maxlen and len(s) > maxlen:
        s = s[:maxlen] + "…"
    return s

def _safe_float(val) -> float:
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
    if score >= 9.0: return "CRITIQUE"
    if score >= 7.0: return "ÉLEVÉ"
    if score >= 4.0: return "MOYEN"
    return "FAIBLE"


class _PageDecorator:
    """Dessine l'en-tête et le pied de page sur chaque page sauf la couverture."""

    def __init__(self, target: str, date_str: str, classification: str):
        self.target         = target
        self.date_str       = date_str
        self.classification = classification

    def on_page(self, canvas, doc):
        if doc.page == 1:
            return
        w, h = A4
        canvas.saveState()

        # En-tête
        canvas.setFillColor(C_HEADER_BG)
        canvas.rect(0, h - 1.1 * cm, w, 1.1 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_ACCENT)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(1 * cm, h - 0.72 * cm, "PenOps v2  |  Security Report")
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(w - 1 * cm, h - 0.72 * cm, f"Cible : {self.target}")

        # Pied de page
        canvas.setFillColor(C_HEADER_BG)
        canvas.rect(0, 0, w, 0.9 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_SUBTEXT)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(1 * cm, 0.32 * cm, f"{self.classification}  |  {self.date_str}")
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(C_ACCENT)
        canvas.drawRightString(w - 1 * cm, 0.32 * cm, f"Page {doc.page}")

        canvas.restoreState()


class PenOpsReportBuilder:
    def __init__(
        self,
        target: str,
        output_path: str,
        operator: str = "PenOps Operator",
        classification: str = "CONFIDENTIEL",
    ):
        self.target         = target
        self.output_path    = output_path
        self.operator       = operator
        self.classification = classification
        self.date_str       = datetime.datetime.now().strftime("%d/%m/%Y à %H:%M")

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

    # ── Couverture ──────────────────────────────────────────────────────────
    def _build_cover(self) -> List[Any]:
        """Page de couverture avec fond sombre et bande d'accent."""
        S = self._styles

        def _cover_canvas(canvas, doc):
            w, h = A4
            canvas.saveState()

            # Fond principal sombre
            canvas.setFillColor(C_COVER_BG)
            canvas.rect(0, 0, w, h, fill=1, stroke=0)

            # Bande supérieure accent
            canvas.setFillColor(C_ACCENT)
            canvas.rect(0, h - 0.7 * cm, w, 0.7 * cm, fill=1, stroke=0)

            # Bande inférieure
            canvas.setFillColor(C_HEADER_BG)
            canvas.rect(0, 0, w, 2.5 * cm, fill=1, stroke=0)

            # Ligne décorative gauche
            canvas.setFillColor(C_ACCENT)
            canvas.rect(1.5 * cm, 2.5 * cm, 0.25 * cm, h - 3.2 * cm, fill=1, stroke=0)

            # Classification (bas de page)
            canvas.setFillColor(C_ACCENT)
            canvas.setFont("Helvetica-Bold", 10)
            canvas.drawCentredString(w / 2, 1.0 * cm, self.classification)

            # Date et opérateur (bas de page)
            canvas.setFillColor(C_WHITE)
            canvas.setFont("Helvetica", 8)
            canvas.drawString(2.5 * cm, 0.4 * cm,
                              f"Généré par {self.operator}  |  {self.date_str}")

            canvas.restoreState()

        # Flowables de la couverture (seront rendus sur le fond sombre)
        cover = [
            Spacer(1, 5.0 * cm),
            Paragraph("PENOPS v2",             S["cover_super"]),
            Spacer(1, 0.3 * cm),
            Paragraph("RAPPORT DE SÉCURITÉ",   S["cover_title"]),
            Spacer(1, 0.5 * cm),
            HRFlowable(width="60%", thickness=3, color=C_ACCENT,
                       hAlign="CENTER", spaceAfter=0.6 * cm),
            Paragraph(f"Cible : {self.target}", S["cover_target"]),
        ]

        # Injection du dessin de fond via un Frame personnalisé n'est pas direct
        # en Platypus — on utilise onFirstPage pour peindre le canvas avant les flowables
        # On stocke la fonction dans une sentinelle appelée à la construction
        self._cover_canvas_fn = _cover_canvas
        return cover

    def build(self) -> str:
        parent = os.path.dirname(os.path.abspath(self.output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

        doc = SimpleDocTemplate(
            self.output_path, pagesize=A4,
            leftMargin=2.2*cm, rightMargin=1.5*cm,
            topMargin=1.8*cm,  bottomMargin=1.5*cm,
        )
        deco  = _PageDecorator(self.target, self.date_str, self.classification)
        story = self._build_cover()
        story.append(PageBreak())
        story += self._build_summary()

        if self.data["network"]: story += self._build_network_section()
        if self.data["shodan"]:  story += self._build_shodan_section()
        if self.data["ports"]:   story += self._build_port_section()
        if self.data["vuln"]:    story += self._build_vuln_section()
        if self.data["web"]:     story += self._build_web_section()
        if self.data["url"]:     story += self._build_url_section()
        if self.data["pass"]:    story += self._build_pass_section()
        if self.data["crack"]:   story += self._build_crack_section()

        cover_fn = getattr(self, "_cover_canvas_fn", None)

        def on_first(canvas, doc):
            if cover_fn:
                cover_fn(canvas, doc)

        doc.build(story, onFirstPage=on_first, onLaterPages=deco.on_page)
        return self.output_path

    # ── Résumé exécutif ─────────────────────────────────────────────────────
    def _build_summary(self) -> List[Any]:
        """Tableau de bord : métriques clés issues de tous les scans disponibles."""
        S  = self._styles
        items = [self._section_title("RÉSUMÉ EXÉCUTIF")]

        metrics = []

        if self.data["ports"]:
            metrics.append(("Ports ouverts",    str(len(self.data["ports"])),    C_INFO))

        if self.data["vuln"]:
            total_cves = sum(len(i.get("cves", [])) for i in self.data["vuln"])
            critical   = sum(
                1 for i in self.data["vuln"]
                for c in i.get("cves", [])
                if _safe_float(c.get("cvss")) >= 9.0
            )
            metrics.append(("CVE trouvées",     str(total_cves),   C_HIGH))
            metrics.append(("CVE critiques",    str(critical),     C_CRITICAL if critical else C_LOW))

        if self.data["web"]:
            total_web = self.data["web"].get("total_vulns", 0)
            metrics.append(("Failles web",      str(total_web),    C_CRITICAL if total_web else C_LOW))

        if self.data["url"]:
            found = self.data["url"].get("found_count", 0)
            metrics.append(("Chemins exposés",  str(found),        C_MEDIUM if found else C_LOW))

        if self.data["pass"]:
            pwned = self.data["pass"].get("pwned", False)
            metrics.append(("Mot de passe",     "COMPROMIS" if pwned else "SAIN",
                            C_CRITICAL if pwned else C_LOW))

        if self.data["network"]:
            metrics.append(("Hôtes réseau",     str(len(self.data["network"])), C_INFO))

        if not metrics:
            items.append(Paragraph("Aucune donnée disponible.", S["body"]))
            return items

        # Tableau de métriques en 3 colonnes
        row_data = [["Indicateur", "Valeur", ""]]
        for label, value, col in metrics:
            row_data.append([
                label,
                Paragraph(f"<font color='{col}'><b>{value}</b></font>", S["body"]),
                "",
            ])

        t = Table(row_data, colWidths=[7*cm, 5*cm, 6.6*cm])
        t.setStyle(self._table_style())
        items.append(t)
        items.append(Spacer(1, 0.3 * cm))
        items.append(Paragraph(
            f"<i>Audit réalisé par <b>{self.operator}</b> le {self.date_str} "
            f"— Classification : {self.classification}</i>",
            S["body_center"]
        ))
        return items

    # ── Section : Réseau ARP ────────────────────────────────────────────────
    def _build_network_section(self) -> List[Any]:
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

    # ── Section : Shodan OSINT ──────────────────────────────────────────────
    def _build_shodan_section(self) -> List[Any]:
        items = [self._section_title("OSINT — SHODAN")]
        d = self.data["shodan"]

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
        t = Table(meta_rows, colWidths=[4*cm, 14.6*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1),  C_HEADER_BG),
            ("TEXTCOLOR",     (0, 0), (0, -1),  C_WHITE),
            ("FONTNAME",      (0, 0), (0, -1),  "Helvetica-Bold"),
            ("GRID",          (0, 0), (-1, -1), 0.5, C_BORDER),
            ("FONTSIZE",      (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS",(1, 0), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        items.append(t)
        return items

    # ── Section : Ports ─────────────────────────────────────────────────────
    def _build_port_section(self) -> List[Any]:
        items = [self._section_title("PORTS OUVERTS (TCP Scan)")]
        items.append(Paragraph(
            f"<b>{len(self.data['ports'])}</b> port(s) ouvert(s) détecté(s) sur <b>{self.target}</b>",
            self._styles["body"]
        ))
        rows = [["Port", "Service", "Version / Banner"]]
        for p in self.data["ports"]:
            version = p.get("version")
            banner  = p.get("banner") or ""
            display = _safe_str(version) if version else _safe_str(banner, maxlen=70)
            rows.append([
                str(p.get("port", "?")),
                _safe_str(p.get("service")),
                display,
            ])
        t = Table(rows, colWidths=[2.5*cm, 4*cm, 12.1*cm])
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ── Section : CVE ───────────────────────────────────────────────────────
    def _build_vuln_section(self) -> List[Any]:
        items = [self._section_title("VULNÉRABILITÉS CVE (NVD / NIST)")]
        total_cves = sum(len(i.get("cves", [])) for i in self.data["vuln"])
        critical   = sum(
            1 for i in self.data["vuln"]
            for c in i.get("cves", [])
            if _safe_float(c.get("cvss")) >= 9.0
        )
        col_crit = C_CRITICAL if critical else C_LOW
        items.append(Paragraph(
            f"Total CVE : <b>{total_cves}</b>  |  "
            f"Critiques (CVSS ≥ 9.0) : <font color='{col_crit}'><b>{critical}</b></font>",
            self._styles["body"]
        ))
        items.append(Spacer(1, 0.2 * cm))

        for item in self.data["vuln"]:
            port    = item.get("port", "?")
            service = _safe_str(item.get("version") or item.get("service"), default="Unknown")
            cves    = item.get("cves", [])

            items.append(Paragraph(
                f"<b>Port {port}</b> — {service}",
                self._styles["body"]
            ))

            if not cves:
                label = "Aucune CVE trouvée" if item.get("search_term") \
                    else f"Non analysé ({_safe_str(item.get('skip_reason'), default='?')})"
                items.append(Paragraph(f"<i>{label}</i>", self._styles["body"]))
                items.append(Spacer(1, 0.2 * cm))
                continue

            rows = [["ID CVE", "CVSS", "Sévérité", "Description"]]
            for cve in cves[:8]:
                raw_cvss     = cve.get("cvss")
                score        = _safe_float(raw_cvss)
                col          = _cvss_color(score)
                cvss_display = "N/A" if raw_cvss in (None, "N/A", "") else f"{score:.1f}"
                severity     = _cvss_label(score) if raw_cvss not in (None, "N/A", "") else "N/A"

                cve_cell = Paragraph(
                    f"<font color='{col}'><b>{_safe_str(cve.get('id'))}</b></font>",
                    self._styles["body"]
                )
                sev_cell = Paragraph(
                    f"<font color='{col}'><b>{severity}</b></font>",
                    self._styles["body"]
                )
                desc_cell = Paragraph(
                    _safe_str(cve.get("summary"), maxlen=120),
                    self._styles["body"]
                )
                rows.append([cve_cell, cvss_display, sev_cell, desc_cell])

            t = Table(rows, colWidths=[3.5*cm, 1.5*cm, 2.5*cm, 11.1*cm])
            t.setStyle(self._table_style())
            items.append(t)
            items.append(Spacer(1, 0.3 * cm))

        return items

    # ── Section : Web (XSS / SQLi / SSTI) ──────────────────────────────────
    def _build_web_section(self) -> List[Any]:
        items = [self._section_title("WEB VULNERABILITIES (XSS, SQLi, SSTI)")]
        d     = self.data["web"]
        total = d.get("total_vulns", 0)
        col_total = C_CRITICAL if total > 0 else C_LOW
        items.append(Paragraph(
            f"Cible : <b>{_safe_str(d.get('target'))}</b>  |  "
            f"Total failles : <font color='{col_total}'><b>{total}</b></font>",
            self._styles["body"]
        ))
        items.append(Spacer(1, 0.2 * cm))

        summary_rows = [["Type", "Statut", "Failles détectées"]]
        for key, label, count_key in [
            ("xss",  "XSS Reflected", "vulnerabilities_found"),
            ("sqli", "SQL Injection",  "vulnerabilities"),
            ("ssti", "Server-Side Template Injection", "vulnerabilities"),
        ]:
            v      = d.get(key) or {}
            status = v.get("status", "CLEAN")
            count  = v.get(count_key, 0) or 0
            col    = C_CRITICAL if status == "VULNERABLE" else C_LOW
            summary_rows.append([
                label,
                Paragraph(f"<font color='{col}'><b>{status}</b></font>", self._styles["body"]),
                str(count),
            ])

        t = Table(summary_rows, colWidths=[5*cm, 5*cm, 8.6*cm])
        t.setStyle(self._table_style())
        items.append(t)

        xss     = d.get("xss") or {}
        details = xss.get("details") or []
        if details:
            items.append(Spacer(1, 0.3 * cm))
            items.append(Paragraph("<b>Détails XSS détectés :</b>", self._styles["body"]))
            det_rows = [["Vecteur", "URL / Paramètre", "Payload"]]
            for det in details[:20]:
                vector  = _safe_str(det.get("vector"), maxlen=20)
                url_p   = _safe_str(det.get("url") or det.get("param") or det.get("location"), maxlen=45)
                payload = _safe_str(det.get("payload") or det.get("vector"), maxlen=60)
                det_rows.append([vector, url_p, payload])
            t2 = Table(det_rows, colWidths=[3*cm, 7*cm, 8.6*cm])
            t2.setStyle(self._table_style())
            items.append(t2)

        return items

    # ── Section : Password Breach ───────────────────────────────────────────
    def _build_pass_section(self) -> List[Any]:
        items = [self._section_title("PASSWORD BREACH CHECK (HIBP)")]
        d      = self.data["pass"]
        pwned  = d.get("pwned", False)
        status = "COMPROMIS" if pwned else "SAIN"
        col    = C_CRITICAL if pwned else C_LOW
        count  = d.get("count", 0)

        rows = [
            ["Mot de passe testé", _safe_str(d.get("password"))],
            ["Statut HIBP",
             Paragraph(f"<font color='{col}'><b>{status}</b></font>", self._styles["body"])],
            ["Fuites connues",
             Paragraph(f"<font color='{col}'><b>{count:,}</b></font>", self._styles["body"])],
        ]
        t = Table(rows, colWidths=[4*cm, 14.6*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1),  C_HEADER_BG),
            ("TEXTCOLOR",     (0, 0), (0, -1),  C_WHITE),
            ("FONTNAME",      (0, 0), (0, -1),  "Helvetica-Bold"),
            ("GRID",          (0, 0), (-1, -1), 0.5, C_BORDER),
            ("FONTSIZE",      (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS",(1, 0), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        items.append(t)
        return items

    # ── Section : URL Enum ──────────────────────────────────────────────────
    def _build_url_section(self) -> List[Any]:
        items = [self._section_title("DIRBUSTER — CHEMINS DÉCOUVERTS")]
        data  = self.data["url"]
        found = data.get("found_count", 0)
        items.append(Paragraph(
            f"Cible : <b>{_safe_str(data.get('target'))}</b>  |  "
            f"Chemins découverts : <b>{found}</b>",
            self._styles["body"]
        ))
        rows = [["Code", "Chemin / URL", "Label"]]
        for r in data.get("results", []):
            code   = r.get("status", "?")
            col    = C_CRITICAL if code == 200 else (C_MEDIUM if code in (301, 302) else C_SUBTEXT)
            code_p = Paragraph(
                f"<font color='{col}'><b>{code}</b></font>",
                self._styles["body"]
            )
            rows.append([
                code_p,
                _safe_str(r.get("url"), maxlen=75),
                _safe_str(r.get("label"), maxlen=20),
            ])
        if len(rows) > 1:
            t = Table(rows, colWidths=[2*cm, 12*cm, 4.6*cm])
            t.setStyle(self._table_style())
            items.append(t)
        return items

    # ── Section : Hash Crack ────────────────────────────────────────────────
    def _build_crack_section(self) -> List[Any]:
        items = [self._section_title("HASH CRACKING")]
        d = self.data["crack"]

        raw_hash     = _safe_str(d.get("hash"))
        hash_display = (raw_hash[:40] + "…") if len(raw_hash) > 40 else raw_hash
        status       = _safe_str(d.get("status"))
        plain        = _safe_str(d.get("plain"), default="Non trouvé")
        col_status   = C_LOW if status == "SUCCESS" else C_CRITICAL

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
            colWidths=[17.9 * cm]
        )
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), C_HEADER_BG),
            ("LINEBELOW",     (0, 0), (-1, -1), 2,   C_ACCENT),
            ("TOPPADDING",    (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        return KeepTogether([Spacer(1, 0.5 * cm), t, Spacer(1, 0.2 * cm)])

    def _table_style(self) -> TableStyle:
        return TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0),  C_HEADER_BG),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  C_WHITE),
            ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("GRID",          (0, 0), (-1, -1), 0.4, C_BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_LIGHT_ROW]),
            ("FONTSIZE",      (0, 0), (-1, -1), 8),
            ("ALIGN",         (0, 0), (-1, -1), "LEFT"),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])

    def _build_styles(self) -> Dict[str, ParagraphStyle]:
        base = getSampleStyleSheet()

        def ps(name, **kw):
            return ParagraphStyle(name, parent=base["Normal"], **kw)

        return {
            "cover_super"  : ps("cover_super",  fontSize=13, textColor=C_ACCENT,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                spaceBefore=0, spaceAfter=4),
            "cover_title"  : ps("cover_title",  fontSize=30, textColor=C_WHITE,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                spaceBefore=0, spaceAfter=8),
            "cover_target" : ps("cover_target", fontSize=16, textColor=C_ACCENT,
                                alignment=TA_CENTER, spaceBefore=10, spaceAfter=6),
            "body"         : ps("body",          fontSize=9,  leading=13,
                                textColor=C_TEXT),
            "body_center"  : ps("body_center",   fontSize=9,  alignment=TA_CENTER,
                                textColor=C_SUBTEXT),
            "section"      : ps("section",       fontSize=11, textColor=C_WHITE,
                                fontName="Helvetica-Bold"),
        }
