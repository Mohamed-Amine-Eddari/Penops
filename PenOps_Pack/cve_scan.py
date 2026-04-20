"""
Module: cve_scan.py
Description: Orchestrateur : PortScanner (+banner grab) → CVESearcher (NVD v2).

REFACTOR v2:
  - Utilise le champ 'version' extrait de la bannière (pas juste 'service').
  - Filtrage intelligent : pas de recherche CVE sur les services génériques
    non versionnés (ftp, ssh nus sans bannière).
  - Rate-limiting délégué à CVESearcher (plus de time.sleep en dur).
  - Rapport affiché via print_table() pour un rendu pro.
"""

import re
from typing import List, Dict, Optional

from tool_style import ToolStyle
from port_scanner import PortScanner
from cve_search import CVESearcher


class VulnScanner:
    """Scan automatique ports + lookup CVE sur chaque service versionné."""

    # Services génériques sans intérêt pour la recherche CVE (trop flou)
    GENERIC_SERVICES = {"ftp", "ssh", "telnet", "smtp", "pop3", "imap",
                        "http", "https", "dns", "unknown", "-"}

    def __init__(self) -> None:
        self.style = ToolStyle()
        self.port_scanner = PortScanner()
        self.cve_searcher = CVESearcher()

    # ─────────────────────────────────────────────
    # NETTOYAGE DU TERME DE RECHERCHE
    # ─────────────────────────────────────────────

    def _build_search_term(self, port_info: Dict) -> Optional[str]:
        """
        Construit le meilleur terme de recherche CVE possible.

        Ordre de priorité :
            1. version extraite de la bannière ('Apache 2.4.41')
            2. service + version simple ('vsftpd 2.3.4')
            3. rien → port ignoré (sinon recherche trop floue)
        """
        version = port_info.get("version", "").strip()
        service = port_info.get("service", "").strip().lower()

        # Si on n'a QUE le nom de service générique, on skip (sinon bruit énorme)
        if not version or version.lower() == service:
            if service in self.GENERIC_SERVICES:
                return None
            version = service

        # Nettoyage : on garde max 3 mots pour éviter les bannières trop longues
        words = re.split(r"\s+", version)
        return " ".join(words[:3]) if words else None

    # ─────────────────────────────────────────────
    # ANALYSE COMPLÈTE
    # ─────────────────────────────────────────────

    def analyze_target(self, target: str,
                       port_range: range = range(1, 1025)) -> List[Dict]:
        """
        1. Scan des ports (avec banner grabbing)
        2. Recherche CVE pour chaque service identifié
        """
        self.style.print_section(f"ANALYSE DE VULNÉRABILITÉS : {target}")

        # ─── Étape 1 : reconnaissance
        self.style.notify_info("Étape 1/2 — Scan de ports...")
        open_ports = self.port_scanner.scan(target, port_range)

        if not open_ports:
            self.style.notify_warning("Aucun port ouvert. Analyse CVE annulée.")
            return []

        # ─── Étape 2 : CVE lookup
        self.style.notify_info(f"Étape 2/2 — Recherche CVE pour {len(open_ports)} service(s)...")
        report: List[Dict] = []

        for port_info in open_ports:
            search_term = self._build_search_term(port_info)

            if not search_term:
                self.style.notify_debug(
                    f"Port {port_info['port']} : service générique sans version, skipped."
                )
                report.append({**port_info, "search_term": None, "cves": []})
                continue

            self.style.notify_info(f"   → Port {port_info['port']} : recherche '{search_term}'")
            cves = self.cve_searcher.search_by_product(search_term, limit=5)
            report.append({**port_info, "search_term": search_term, "cves": cves})

        return report

    # ─────────────────────────────────────────────
    # AFFICHAGE DU RAPPORT
    # ─────────────────────────────────────────────

    def display_report(self, report: List[Dict]) -> None:
        """Affiche un rapport structuré avec code couleur par gravité."""
        self.style.print_section("RAPPORT DE VULNÉRABILITÉS")

        if not report:
            self.style.notify_info("Rien à signaler.")
            return

        # Synthèse en tête
        total_cves = sum(len(item["cves"]) for item in report)
        critical_count = 0
        for item in report:
            for cve in item["cves"]:
                try:
                    if float(cve.get("cvss", 0)) >= 9.0:
                        critical_count += 1
                except (ValueError, TypeError):
                    continue

        summary_rows = [
            ("Ports analysés",      len(report)),
            ("CVE trouvées",        total_cves),
            ("Dont CRITIQUES (>=9)", critical_count),
        ]
        self.style.print_table(["Métrique", "Valeur"], summary_rows, "Synthèse")

        # Détail par port
        for item in report:
            port = item["port"]
            service = item.get("version", item.get("service", "?"))
            cves = item["cves"]

            print(f"\n[PORT {port}] {service}")

            if not cves:
                if item.get("search_term"):
                    self.style.notify_success("   Aucune CVE connue pour ce service.")
                else:
                    self.style.notify_info("   Service générique — recherche non pertinente.")
                continue

            # Top 3 CVE du service
            for cve in cves[:3]:
                cve_id = cve.get("id", "N/A")
                cvss = cve.get("cvss", "N/A")
                summary_short = (cve.get("summary", "") or "")[:90].replace("\n", " ")

                try:
                    score = float(cvss) if cvss != "N/A" else 0.0
                except (ValueError, TypeError):
                    score = 0.0

                tag = "CRIT" if score >= 9.0 else "HIGH" if score >= 7.0 else "MED "
                print(f"   [{tag}] {cve_id} ({cvss}) — {summary_short}...")


if __name__ == "__main__":
    try:
        scanner = VulnScanner()
        target = input("IP/Domaine cible : ").strip()
        if target:
            report = scanner.analyze_target(target)
            scanner.display_report(report)
    except KeyboardInterrupt:
        print("\n[!] Interrompu.")
