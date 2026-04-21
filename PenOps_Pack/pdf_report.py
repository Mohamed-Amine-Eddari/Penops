"""
Module  : pdf_report.py
Version : 1.0
Description : Génère un rapport PDF professionnel à partir des résultats
              d'un scan PenOps (port_scan, vuln_scan, url_enum, xss_scan).

Dépendances : pip install reportlab
Usage       :
    from pdf_report import PenOpsReportBuilder
    builder = PenOpsReportBuilder(target="10.0.2.4", output_path="/tmp/report.pdf")
    builder.add_port_scan(port_results)
    builder.add_vuln_scan(vuln_results)
    builder.add_url_enum(url_results)
    builder.add_xss_scan(xss_results)
    path = builder.build()
"""

import os
import datetime
from typing import Optional, List, Dict, Any

from reportlab.lib                  import colors
from reportlab.lib.pagesizes        import A4
from reportlab.lib.styles           import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units            import cm
from reportlab.lib.enums            import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus             import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.platypus.flowables  import BalancedColumns
from reportlab.graphics.shapes     import Drawing, Rect, String
from reportlab.graphics             import renderPDF


# ── Palette PenOps ─────────────────────────────────────────────────────────
C_BG        = colors.HexColor("#0D1117")   # fond cover
C_ACCENT    = colors.HexColor("#00D4FF")   # bleu cyan PenOps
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


# ── Helpers sévérité ───────────────────────────────────────────────────────
def _safe_float(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _severity(cvss: float) -> tuple:
    """Retourne (label, couleur) en fonction du score CVSS."""
    if cvss >= 9.0:
        return "CRITIQUE", C_CRITICAL
    if cvss >= 7.0:
        return "ÉLEVÉE",   C_HIGH
    if cvss >= 4.0:
        return "MOYENNE",  C_MEDIUM
    if cvss > 0:
        return "FAIBLE",   C_LOW
    return "N/A",          C_SUBTEXT


# ══════════════════════════════════════════════════════════════════════════
# PAGE TEMPLATE (header / footer)
# ══════════════════════════════════════════════════════════════════════════

class _PageTemplate:
    """Canvas callbacks pour header et footer sur chaque page (sauf cover)."""

    def __init__(self, target: str, date_str: str):
        self.target   = target
        self.date_str = date_str

    def on_page(self, canvas, doc):
        if doc.page == 1:          # cover → pas de header/footer
            return
        canvas.saveState()
        w, h = A4

        # ── Header ──
        canvas.setFillColor(C_HEADER_BG)
        canvas.rect(0, h - 1.1 * cm, w, 1.1 * cm, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(C_ACCENT)
        canvas.drawString(1 * cm, h - 0.75 * cm, "PenOps v2  ·  Security Report")
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(w - 1 * cm, h - 0.75 * cm, f"Target : {self.target}")

        # ── Footer ──
        canvas.setFillColor(C_BORDER)
        canvas.rect(0, 0, w, 0.6 * cm, fill=1, stroke=0)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(C_SUBTEXT)
        canvas.drawString(1 * cm, 0.2 * cm, f"Généré le {self.date_str}  ·  PenOps Framework v2")
        canvas.drawRightString(w - 1 * cm, 0.2 * cm, f"Page {doc.page}")

        canvas.restoreState()


# ══════════════════════════════════════════════════════════════════════════
# BUILDER PRINCIPAL
# ══════════════════════════════════════════════════════════════════════════

class PenOpsReportBuilder:
    """
    Construit un rapport PDF professionnel multi-sections.

    Sections disponibles (ajout optionnel dans n'importe quel ordre) :
        add_port_scan(results)   — liste de dicts {port, service, version, banner}
        add_vuln_scan(results)   — liste de dicts {port, service, version, cves:[...]}
        add_url_enum(results)    — dict {target, found_count, results:[{url,status,label}]}
        add_xss_scan(results)    — dict {target, vulnerabilities_found, status, details?}
    """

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
        self.date_file      = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

        self._port_data: Optional[List[Dict]] = None
        self._vuln_data: Optional[List[Dict]] = None
        self._url_data:  Optional[Dict]       = None
        self._xss_data:  Optional[Dict]       = None

        self._styles = self._build_styles()

    # ── Alimentation des sections ─────────────────────────────────────────

    def add_port_scan(self, results: List[Dict]) -> "PenOpsReportBuilder":
        self._port_data = results
        return self

    def add_vuln_scan(self, results: List[Dict]) -> "PenOpsReportBuilder":
        self._vuln_data = results
        # Dérive aussi le port scan si non fourni séparément
        if self._port_data is None:
            self._port_data = [
                {k: v for k, v in r.items() if k != "cves"}
                for r in results
            ]
        return self

    def add_url_enum(self, results: Dict) -> "PenOpsReportBuilder":
        self._url_data = results
        return self

    def add_xss_scan(self, results: Dict) -> "PenOpsReportBuilder":
        self._xss_data = results
        return self

    # ── Point d'entrée principal ──────────────────────────────────────────

    def build(self) -> str:
        """Compile toutes les sections et écrit le PDF. Retourne le chemin."""
        os.makedirs(os.path.dirname(os.path.abspath(self.output_path)), exist_ok=True)

        tpl = _PageTemplate(self.target, self.date_str)
        doc = SimpleDocTemplate(
            self.output_path,
            pagesize=A4,
            leftMargin=1.5 * cm,
            rightMargin=1.5 * cm,
            topMargin=1.8 * cm,
            bottomMargin=1.5 * cm,
        )

        story: List[Any] = []

        # 1. Page de couverture
        story += self._build_cover()
        story.append(PageBreak())

        # 2. Résumé exécutif
        story += self._build_executive_summary()
        story.append(Spacer(1, 0.5 * cm))

        # 3. Ports découverts
        if self._port_data is not None:
            story += self._build_port_section()
            story.append(Spacer(1, 0.4 * cm))

        # 4. Analyse de vulnérabilités
        if self._vuln_data is not None:
            story += self._build_vuln_section()
            story.append(Spacer(1, 0.4 * cm))

        # 5. Énumération Web
        if self._url_data is not None:
            story += self._build_url_section()
            story.append(Spacer(1, 0.4 * cm))

        # 6. Scanner XSS
        if self._xss_data is not None:
            story += self._build_xss_section()

        doc.build(
            story,
            onFirstPage=tpl.on_page,
            onLaterPages=tpl.on_page,
        )
        return self.output_path

    # ══════════════════════════════════════════════════════════════════════
    # COVER PAGE
    # ══════════════════════════════════════════════════════════════════════

    def _build_cover(self) -> List[Any]:
        S = self._styles
        items = []

        # Grand espace en haut (la cover est dessinée via canvas donc on
        # positionne les éléments avec des spacers)
        items.append(Spacer(1, 3.5 * cm))

        # Titre principal
        items.append(Paragraph("PENOPS SECURITY", S["cover_super"]))
        items.append(Spacer(1, 0.2 * cm))
        items.append(Paragraph("RAPPORT D'AUDIT", S["cover_title"]))
        items.append(Spacer(1, 0.15 * cm))
        items.append(HRFlowable(width="80%", thickness=2, color=C_ACCENT,
                                spaceAfter=0.4 * cm, lineCap="round"))

        # Cible
        items.append(Paragraph("CIBLE", S["cover_label"]))
        items.append(Paragraph(self.target, S["cover_target"]))
        items.append(Spacer(1, 1.5 * cm))

        # Tableau de méta-données
        meta_data = [
            ["Opérateur",       self.operator],
            ["Date",            self.date_str],
            ["Classification",  self.classification],
            ["Framework",       "PenOps v2  ·  MCP Edition"],
        ]
        meta_table = Table(meta_data, colWidths=[4.5 * cm, 10 * cm])
        meta_table.setStyle(TableStyle([
            ("FONTNAME",    (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE",    (0, 0), (-1, -1), 9),
            ("FONTNAME",    (0, 0), (0, -1),  "Helvetica-Bold"),
            ("TEXTCOLOR",   (0, 0), (0, -1),  C_ACCENT),
            ("TEXTCOLOR",   (1, 0), (1, -1),  C_WHITE),
            ("BACKGROUND",  (0, 0), (-1, -1), colors.HexColor("#111827")),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1),
             [colors.HexColor("#111827"), colors.HexColor("#1A2233")]),
            ("TOPPADDING",  (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("BOX",         (0, 0), (-1, -1), 1, C_ACCENT),
            ("LINEBELOW",   (0, 0), (-1, -2), 0.3, colors.HexColor("#2A3A4F")),
        ]))
        items.append(meta_table)

        # Badge classification
        items.append(Spacer(1, 1.5 * cm))
        badge_color = (
            C_CRITICAL if "SECRET" in self.classification.upper()
            else C_HIGH  if "CONFIDENTIEL" in self.classification.upper()
            else C_INFO
        )
        items.append(Paragraph(
            f'<font color="#{badge_color.hexval()[2:].upper()}">'
            f"⬛ {self.classification}</font>",
            S["cover_badge"]
        ))

        return items

    # ══════════════════════════════════════════════════════════════════════
    # RÉSUMÉ EXÉCUTIF
    # ══════════════════════════════════════════════════════════════════════

    def _build_executive_summary(self) -> List[Any]:
        S  = self._styles
        items = [
            self._section_title("RÉSUMÉ EXÉCUTIF"),
        ]

        # Calcul des métriques
        nb_ports  = len(self._port_data) if self._port_data else 0
        nb_cves   = 0
        nb_crit   = 0
        nb_high   = 0
        nb_med    = 0
        if self._vuln_data:
            for row in self._vuln_data:
                for cve in row.get("cves", []):
                    s = _safe_float(cve.get("cvss"))
                    nb_cves += 1
                    if s >= 9.0:   nb_crit += 1
                    elif s >= 7.0: nb_high += 1
                    elif s >= 4.0: nb_med  += 1

        nb_urls = 0
        if self._url_data:
            nb_urls = self._url_data.get("found_count", 0)

        xss_vuln = False
        if self._xss_data:
            xss_vuln = self._xss_data.get("vulnerabilities_found", 0) > 0

        # Cartes métriques
        cards = [
            ("Ports ouverts",   str(nb_ports),          C_INFO),
            ("CVE détectées",   str(nb_cves),            C_MEDIUM if nb_cves else C_LOW),
            ("Critiques",       str(nb_crit),            C_CRITICAL if nb_crit else C_LOW),
            ("Élevées",         str(nb_high),            C_HIGH if nb_high else C_LOW),
        ]
        if nb_urls:
            cards.append(("Chemins web",   str(nb_urls),  C_INFO))
        if self._xss_data is not None:
            cards.append(("XSS",
                          "VULNÉRABLE" if xss_vuln else "SAIN",
                          C_CRITICAL if xss_vuln else C_LOW))

        card_tables = []
        for label, value, col in cards:
            ct = Table(
                [[Paragraph(value, S["card_value"]),
                  Paragraph(label, S["card_label"])]],
                colWidths=[2.2 * cm, 3.8 * cm],
                rowHeights=[1.6 * cm],
            )
            ct.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("BOX",           (0, 0), (-1, -1), 2, col),
                ("LINEAFTER",     (0, 0), (0, -1),  1, col),
                ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
                ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
            ]))
            card_tables.append(ct)

        # Dispose les cartes en grille 3 colonnes
        for i in range(0, len(card_tables), 3):
            row_cards = card_tables[i:i + 3]
            while len(row_cards) < 3:
                row_cards.append(Spacer(1, 1))
            grid = Table([row_cards], colWidths=[6.5 * cm, 6.5 * cm, 6.5 * cm])
            grid.setStyle(TableStyle([
                ("VALIGN",       (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING",  (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ]))
            items.append(grid)
            items.append(Spacer(1, 0.25 * cm))

        # Texte narratif
        risk = "CRITIQUE" if nb_crit else ("ÉLEVÉ" if nb_high else ("MODÉRÉ" if nb_med else "FAIBLE"))
        risk_color = (
            C_CRITICAL if risk == "CRITIQUE"
            else C_HIGH   if risk == "ÉLEVÉ"
            else C_MEDIUM if risk == "MODÉRÉ"
            else C_LOW
        )
        items.append(Spacer(1, 0.3 * cm))
        summary_text = (
            f"L'audit de la cible <b>{self.target}</b> a identifié <b>{nb_ports}</b> port(s) "
            f"ouvert(s) et <b>{nb_cves}</b> vulnérabilité(s) répertoriée(s) dans la base NVD. "
            f"Le niveau de risque global est évalué à "
            f'<font color="#{risk_color.hexval()[2:].upper()}"><b>{risk}</b></font>.'
        )
        if nb_crit:
            summary_text += (
                f" <b>{nb_crit}</b> vulnérabilité(s) de score CVSS ≥ 9.0 nécessitent "
                "une remédiation immédiate."
            )
        items.append(Paragraph(summary_text, S["body"]))

        return items

    # ══════════════════════════════════════════════════════════════════════
    # SECTION PORTS
    # ══════════════════════════════════════════════════════════════════════

    def _build_port_section(self) -> List[Any]:
        S     = self._styles
        items = [self._section_title("PORTS OUVERTS")]

        headers = ["Port", "Service", "Version", "Bannière (extrait)"]
        rows    = [headers]
        for p in (self._port_data or []):
            banner = (p.get("banner") or "")
            # Nettoie les caractères non-ASCII
            banner = "".join(c if 32 <= ord(c) < 127 else "·" for c in banner)[:60]
            rows.append([
                str(p.get("port", "?")),
                str(p.get("service", "?"))[:20],
                str(p.get("version") or "—")[:30],
                banner or "—",
            ])

        col_w = [1.8 * cm, 2.8 * cm, 5 * cm, 9 * cm]
        t = Table(rows, colWidths=col_w, repeatRows=1)
        t.setStyle(self._table_style())
        items.append(t)
        return items

    # ══════════════════════════════════════════════════════════════════════
    # SECTION VULNÉRABILITÉS
    # ══════════════════════════════════════════════════════════════════════

    def _build_vuln_section(self) -> List[Any]:
        S     = self._styles
        items = [self._section_title("ANALYSE DE VULNÉRABILITÉS (NVD v2)")]

        for port_row in (self._vuln_data or []):
            port    = port_row.get("port", "?")
            version = str(port_row.get("version") or port_row.get("service") or "?")[:60]
            cves    = port_row.get("cves", [])
            reason  = port_row.get("skip_reason")

            # En-tête de port
            port_header = Table(
                [[
                    Paragraph(f"PORT {port}", S["port_badge"]),
                    Paragraph(version, S["port_version"]),
                    Paragraph(
                        f"{len(cves)} CVE(s)" if cves else ("Ignoré" if reason else "R.A.S"),
                        S["port_cve_count"]
                    ),
                ]],
                colWidths=[2.2 * cm, 12.5 * cm, 3.9 * cm],
                rowHeights=[0.7 * cm],
            )
            port_header.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1, -1), C_HEADER_BG),
                ("TEXTCOLOR",     (0, 0), (-1, -1), C_WHITE),
                ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
                ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
                ("BOX",           (0, 0), (-1, -1), 0.5, C_BORDER),
            ]))

            block = [port_header]

            if not cves:
                msg = reason if reason else "Aucune vulnérabilité identifiée."
                block.append(Paragraph(f"  ℹ  {msg}", S["no_cve"]))
            else:
                # Table des CVE
                cve_headers = ["CVE ID", "CVSS", "Sévérité", "Date", "Description"]
                cve_rows    = [cve_headers]
                for cve in cves:
                    score     = _safe_float(cve.get("cvss"))
                    sev_lbl, _= _severity(score)
                    desc      = (cve.get("summary") or "")[:120].replace("\n", " ")
                    if len(cve.get("summary") or "") > 120:
                        desc += "…"
                    cve_rows.append([
                        cve.get("id",        "N/A"),
                        str(cve.get("cvss",  "N/A")),
                        sev_lbl,
                        str(cve.get("Published") or "?")[:10],
                        desc,
                    ])

                cve_col_w = [2.5 * cm, 1.5 * cm, 2 * cm, 2 * cm, 10.6 * cm]
                cve_table = Table(cve_rows, colWidths=cve_col_w, repeatRows=1)
                base_style = self._table_style()

                # Colorisation des lignes selon sévérité
                sev_styles = []
                for idx, cve in enumerate(cves, start=1):
                    score = _safe_float(cve.get("cvss"))
                    _, col = _severity(score)
                    sev_styles.append(("TEXTCOLOR", (2, idx), (2, idx), col))
                    sev_styles.append(("FONTNAME",  (2, idx), (2, idx), "Helvetica-Bold"))
                    if score >= 9.0:
                        sev_styles.append(
                            ("BACKGROUND", (0, idx), (-1, idx), colors.HexColor("#FFF5F5"))
                        )

                cve_table.setStyle(TableStyle(base_style._cmds + sev_styles))
                block.append(cve_table)

            items.append(KeepTogether(block))
            items.append(Spacer(1, 0.3 * cm))

        return items

    # ══════════════════════════════════════════════════════════════════════
    # SECTION URL ENUM
    # ══════════════════════════════════════════════════════════════════════

    def _build_url_section(self) -> List[Any]:
        S     = self._styles
        data  = self._url_data or {}
        items = [self._section_title("ÉNUMÉRATION WEB (DirBuster)")]

        items.append(Paragraph(
            f"Cible : <b>{data.get('target', '?')}</b>  ·  "
            f"Chemins trouvés : <b>{data.get('found_count', 0)}</b>",
            S["body"]
        ))
        items.append(Spacer(1, 0.2 * cm))

        results = data.get("results", [])
        if not results:
            items.append(Paragraph("Aucun chemin découvert.", S["no_cve"]))
            return items

        headers = ["URL", "Code HTTP", "Label"]
        rows    = [headers]
        for r in results:
            rows.append([
                str(r.get("url",    "?"))[:70],
                str(r.get("status", "?")),
                str(r.get("label",  "?")),
            ])

        t = Table(rows, colWidths=[12 * cm, 2.5 * cm, 4.1 * cm], repeatRows=1)

        status_styles = []
        for idx, r in enumerate(results, start=1):
            st = r.get("status", 0)
            if st == 200:   col = C_LOW
            elif st in (301, 302): col = C_INFO
            elif st in (401, 403): col = C_MEDIUM
            elif st >= 500: col = C_HIGH
            else:           col = C_SUBTEXT
            status_styles.append(("TEXTCOLOR",   (1, idx), (1, idx), col))
            status_styles.append(("FONTNAME",    (1, idx), (1, idx), "Helvetica-Bold"))

        base = self._table_style()
        t.setStyle(TableStyle(base._cmds + status_styles))
        items.append(t)
        return items

    # ══════════════════════════════════════════════════════════════════════
    # SECTION XSS
    # ══════════════════════════════════════════════════════════════════════

    def _build_xss_section(self) -> List[Any]:
        S    = self._styles
        data = self._xss_data or {}
        items = [self._section_title("SCANNER XSS (Reflected)")]

        vuln_count = data.get("vulnerabilities_found", 0)
        status     = data.get("status", "UNKNOWN")
        status_col = C_CRITICAL if status == "VULNERABLE" else C_LOW

        items.append(Paragraph(
            f"Cible : <b>{data.get('target', '?')}</b>  ·  "
            f'Statut : <font color="#{status_col.hexval()[2:].upper()}"><b>{status}</b></font>  ·  '
            f"Vulnérabilités détectées : <b>{vuln_count}</b>",
            S["body"]
        ))

        details = data.get("details", [])
        if details:
            items.append(Spacer(1, 0.2 * cm))
            headers = ["Vecteur", "URL / Paramètre", "Payload"]
            rows    = [headers]
            for d in details:
                rows.append([
                    str(d.get("vector",  "?")),
                    str(d.get("url",     d.get("param", "?")))[:50],
                    str(d.get("payload", "?"))[:50],
                ])
            t = Table(rows, colWidths=[3 * cm, 9 * cm, 6.6 * cm], repeatRows=1)
            t.setStyle(self._table_style())
            items.append(t)

        return items

    # ══════════════════════════════════════════════════════════════════════
    # HELPERS STYLES
    # ══════════════════════════════════════════════════════════════════════

    def _build_styles(self) -> Dict[str, ParagraphStyle]:
        base = getSampleStyleSheet()

        def ps(name, **kw) -> ParagraphStyle:
            return ParagraphStyle(name, parent=base["Normal"], **kw)

        return {
            # Cover
            "cover_super":   ps("cover_super",  fontSize=11, textColor=C_ACCENT,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                spaceAfter=4),
            "cover_title":   ps("cover_title",  fontSize=28, textColor=C_WHITE,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                spaceAfter=4),
            "cover_label":   ps("cover_label",  fontSize=9,  textColor=C_SUBTEXT,
                                alignment=TA_CENTER, fontName="Helvetica",
                                spaceBefore=16, spaceAfter=2),
            "cover_target":  ps("cover_target", fontSize=20, textColor=C_ACCENT,
                                alignment=TA_CENTER, fontName="Helvetica-Bold",
                                spaceAfter=4),
            "cover_badge":   ps("cover_badge",  fontSize=10, textColor=C_WHITE,
                                alignment=TA_CENTER, fontName="Helvetica-Bold"),

            # Corps
            "body":          ps("body",         fontSize=9,  textColor=C_TEXT,
                                leading=14, spaceAfter=4),
            "no_cve":        ps("no_cve",       fontSize=8,  textColor=C_SUBTEXT,
                                fontName="Helvetica-Oblique", leftIndent=12,
                                spaceBefore=4, spaceAfter=4),

            # Section title
            "section":       ps("section",      fontSize=13, textColor=C_WHITE,
                                fontName="Helvetica-Bold", spaceBefore=8,
                                spaceAfter=6),

            # Table header
            "th":            ps("th",           fontSize=8,  textColor=C_WHITE,
                                fontName="Helvetica-Bold"),

            # Port badge
            "port_badge":    ps("port_badge",   fontSize=9,  textColor=C_ACCENT,
                                fontName="Helvetica-Bold", alignment=TA_CENTER),
            "port_version":  ps("port_version", fontSize=8,  textColor=C_WHITE,
                                fontName="Helvetica"),
            "port_cve_count":ps("port_cve_count",fontSize=8, textColor=C_ACCENT,
                                fontName="Helvetica-Bold", alignment=TA_RIGHT),

            # Card
            "card_value":    ps("card_value",   fontSize=18, textColor=C_TEXT,
                                fontName="Helvetica-Bold", alignment=TA_CENTER),
            "card_label":    ps("card_label",   fontSize=8,  textColor=C_SUBTEXT,
                                fontName="Helvetica", alignment=TA_LEFT,
                                leading=10),
        }

    def _section_title(self, text: str):
        """Barre de section avec fond bleu."""
        t = Table(
            [[Paragraph(text, self._styles["section"])]],
            colWidths=[18.6 * cm],
        )
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, -1), C_HEADER_BG),
            ("TOPPADDING",   (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
            ("LEFTPADDING",  (0, 0), (-1, -1), 12),
            ("LINEBELOW",    (0, 0), (-1, -1), 2, C_ACCENT),
        ]))
        return KeepTogether([t, Spacer(1, 0.25 * cm)])

    def _table_style(self) -> TableStyle:
        """Style de tableau réutilisable."""
        return TableStyle([
            # En-tête
            ("BACKGROUND",    (0, 0), (-1, 0),  C_HEADER_BG),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  C_WHITE),
            ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, 0),  8),
            ("TOPPADDING",    (0, 0), (-1, 0),  7),
            ("BOTTOMPADDING", (0, 0), (-1, 0),  7),

            # Corps
            ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 1), (-1, -1), 7.5),
            ("TOPPADDING",    (0, 1), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
            ("TEXTCOLOR",     (0, 1), (-1, -1), C_TEXT),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_WHITE, C_LIGHT_ROW]),

            # Bordures
            ("BOX",           (0, 0), (-1, -1), 0.5, C_BORDER),
            ("INNERGRID",     (0, 0), (-1, -1), 0.3, C_BORDER),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 6),
        ])


# ══════════════════════════════════════════════════════════════════════════
# TEST STANDALONE
# ══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    sample_vuln = [
        {
            "port": 21, "service": "ftp", "version": "vsftpd 2.3.4",
            "banner": "220 (vsFTPd 2.3.4)",
            "cves": [{"id": "CVE-2011-2523", "cvss": 9.8, "Published": "2019-11-27",
                      "summary": "vsftpd 2.3.4 contains a backdoor opening a shell on port 6200."}],
        },
        {
            "port": 22, "service": "ssh", "version": "OpenSSH 4.7p1",
            "banner": "SSH-2.0-OpenSSH_4.7p1",
            "cves": [{"id": "CVE-2007-4752", "cvss": 7.5, "Published": "2007-09-12",
                      "summary": "OpenSSH before 4.7 privilege escalation via X11 cookie."}],
        },
        {
            "port": 80, "service": "http", "version": "Apache 2.2.8",
            "banner": "HTTP/1.1 200 OK Server: Apache/2.2.8",
            "cves": [{"id": "CVE-2007-4465", "cvss": 6.1, "Published": "2007-09-14",
                      "summary": "XSS in mod_autoindex.c Apache HTTP Server before 2.2.6."}],
        },
    ]

    path = PenOpsReportBuilder(
        target="10.0.2.4",
        output_path="/tmp/penops_test_report.pdf",
        operator="Test Operator",
    ).add_vuln_scan(sample_vuln).build()

    print(f"[+] Rapport généré : {path}")
