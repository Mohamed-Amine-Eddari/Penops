"""
Fichier: main.py
Description: Point d'entrée CLI du framework PenOps.
             Menu principal qui orchestre les modules spécialisés.

REFACTOR v2:
  - Appels alignés avec les nouvelles signatures (display_results, etc.).
  - Blocs try/except plus précis (KeyboardInterrupt distinct des erreurs runtime).
  - Mode mangling exposé dans le menu hash cracker.
  - Enregistrement universel de l'historique pour le rapport consolidé.
"""

import sys
import os
import time

# ─────────────────────────────────────────────────────────────
# RÉSOLUTION ROBUSTE DES CHEMINS
# ─────────────────────────────────────────────────────────────
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

print("[*] Initialisation du framework PenOps v2...")

from tool_style import ToolStyle
from network_scanner import NetworkScanner
from port_scanner import PortScanner
from shodan_scan import ShodanScanner
from passpwnd import BreachChecker
from url_enum import UrlEnum
from cve_search import CVESearcher
from cve_scan import VulnScanner
from hashcracker import HashCracker
from web_vuln_scanner import WebVulnScanner
from pdf_report import PenOpsReportBuilder


class PenopsShell:
    """Menu principal CLI."""

    def __init__(self):
        self.style = ToolStyle()
        # État global de la session : stocke les résultats de chaque module
        # pour permettre la génération d'un rapport PDF consolidé en fin de session.
        self.history = {
            "target": None,       # Cible principale de l'audit
            "network_scan": None, # Résultats ARP
            "port_scan": None,    # Liste des ports et bannières
            "shodan": None,       # Données OSINT Shodan
            "pass_check": None,   # Résultat HIBP
            "url_enum": None,     # Chemins web trouvés
            "vuln_scan": None,    # Rapport CVE détaillé
            "crack_scan": None,   # Résultat du cassage de hash
            "web_scan": None      # Failles XSS/SQLi/SSTI
        }

    @staticmethod
    def clear_screen():
        """Nettoie le terminal de façon multi-système."""
        os.system("cls" if os.name == "nt" else "clear")

    @staticmethod
    def pause():
        """Marque une pause pour laisser l'utilisateur lire les résultats."""
        print()
        input("Appuyez sur ENTRÉE pour revenir au menu...")

    # ─────────────────────────────────────────────
    # ACTIONS (Gestionnaires de menus)
    # ─────────────────────────────────────────────

    def menu_network_scan(self):
        """Lance la découverte d'hôtes sur un réseau local via ARP."""
        print("\n--- [1] SCAN RÉSEAU (ARP Discovery) ---")
        target = input("Plage IP (ex: 192.168.1.0/24) > ").strip()
        if target:
            try:
                scanner = NetworkScanner()
                results = scanner.scan(target)
                scanner.display_results(results)
                # Sauvegarde pour le rapport final
                self.history["network_scan"] = results
                if not self.history["target"]:
                    self.history["target"] = target
            except KeyboardInterrupt:
                self.style.notify_warning("Scan interrompu.")
            except Exception as e:
                self.style.notify_error(f"Erreur : {e}")
        self.pause()

    def menu_port_scan(self):
        print("\n--- [2] SCAN DE PORTS ---")
        target = input("IP/Domaine cible > ").strip()
        if target:
            try:
                scanner = PortScanner()
                results = scanner.scan(target, range(1, 1025))
                scanner.display_results(results, target)
                self.history["port_scan"] = results
                self.history["target"] = target
            except KeyboardInterrupt:
                self.style.notify_warning("Scan interrompu.")
            except Exception as e:
                self.style.notify_error(f"Erreur : {e}")
        self.pause()

    def menu_shodan(self):
        print("\n--- [3] OSINT SHODAN ---")
        scanner = ShodanScanner()
        if scanner.authenticate():
            target = input("IP cible > ").strip()
            if target:
                res = scanner.scan_ip(target)
                if res:
                    self.history["shodan"] = res
                    self.history["target"] = target
        self.pause()

    def menu_pass_check(self):
        print("\n--- [4] CHECKER DE MOT DE PASSE ---")
        pwd = input("Mot de passe à tester : ").strip()
        if pwd:
            checker = BreachChecker()
            count = checker.check_password(pwd)
            checker.display_results(pwd, count)
            # Enregistrement du résultat
            self.history["pass_check"] = {"password": pwd, "count": count, "pwned": count > 0}
        self.pause()

    def menu_url_enum(self):
        print("\n--- [5] ÉNUMÉRATION WEB (DirBuster) ---")
        url = input("URL cible > ").strip()
        if url:
            if not url.startswith("http"):
                url = "http://" + url
            wlist = input("Wordlist (Entrée = liste intégrée) > ").strip() or None
            scanner = UrlEnum()
            results = scanner.scan(url, wlist)
            scanner.display_results(results)
            # Formater pour le rapport PDF
            formatted_results = {
                "target": url,
                "found_count": len(results),
                "results": [{"url": u, "status": s, "label": scanner._status_label(s)} for u, s in results]
            }
            self.history["url_enum"] = formatted_results
            self.history["target"] = url
        self.pause()

    def menu_cve_search(self):
        print("\n--- [6] RECHERCHE CVE (NVD v2) ---")
        print("1. Recherche par ID (ex: CVE-2021-44228)")
        print("2. Recherche par produit (ex: Apache 2.4)")
        choice = input("Choix > ").strip()
        searcher = CVESearcher()

        if choice == "1":
            cve_id = input("ID CVE > ").strip()
            if cve_id:
                searcher.display_cve(searcher.search_by_id(cve_id))
        elif choice == "2":
            prod = input("Produit > ").strip()
            if prod:
                for item in searcher.search_by_product(prod):
                    searcher.display_cve(item)
        self.pause()

    def menu_vuln_scan(self):
        print("\n--- [7] SCAN DE VULNÉRABILITÉS COMPLET ---")
        target = input("IP/Domaine cible > ").strip()
        if target:
            try:
                scanner = VulnScanner()
                report = scanner.analyze_target(target)
                scanner.display_report(report)
                self.history["vuln_scan"] = report
                self.history["target"] = target
            except KeyboardInterrupt:
                self.style.notify_warning("Analyse interrompue.")
        self.pause()

    def menu_hash_crack(self):
        print("\n--- [8] HASH CRACKER (Dictionnaire) ---")
        target_hash = input("Hash à casser > ").strip()
        if not target_hash:
            self.style.notify_error("Hash manquant.")
            self.pause()
            return

        wlist = input("Chemin wordlist > ").strip()
        if not wlist:
            self.style.notify_error("Wordlist obligatoire.")
            self.pause()
            return

        mangling = input("Activer mangling (capitalize, +1, +123...) ? [o/N] > ").strip().lower() == "o"
        cracker = HashCracker()
        results = cracker.crack(target_hash, wlist, use_mangling=mangling)
        
        # Enregistrement pour le rapport (récupère le premier résultat si existant)
        if results and target_hash in results:
            self.history["crack_scan"] = {"hash": target_hash, "plain": results[target_hash], "status": "SUCCESS"}
        else:
            self.history["crack_scan"] = {"hash": target_hash, "plain": "N/A", "status": "FAILED"}
            
        self.pause()

    def menu_web_scan(self):
        print("\n--- [9] SCANNER WEB COMPLET (XSS, SQLi, SSTI) ---")
        url = input("URL cible > ").strip()
        if url:
            if not url.startswith("http"):
                url = "http://" + url
            try:
                scanner = WebVulnScanner()
                results = scanner.scan(url)
                self.history["web_scan"] = results
                self.history["target"] = url
            except KeyboardInterrupt:
                self.style.notify_warning("Scan interrompu.")
            except Exception as e:
                self.style.notify_error(f"Erreur : {e}")
        self.pause()

    def menu_generate_report(self):
        print("\n--- [10] GÉNÉRATION DU RAPPORT FINAL ---")
        if not self.history["target"] and not any(v for k,v in self.history.items() if k != "target" and v):
            self.style.notify_error("Aucune manipulation effectuée. Impossible de générer un rapport.")
            self.pause()
            return

        target = self.history["target"] or "PenOps_Target"
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        # Nettoyage sécurisé pour Windows (suppression de : / \ etc)
        safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_").replace("\\", "_")
        output_path = f"reports/report_{safe_target}_{timestamp}.pdf"

        self.style.notify_info(f"Préparation du rapport pour {target}...")
        
        try:
            builder = PenOpsReportBuilder(target=target, output_path=output_path)
            
            # Transfert de la session entière au Builder
            if self.history["network_scan"]: builder.add_network_scan(self.history["network_scan"])
            if self.history["port_scan"]:    builder.add_port_scan(self.history["port_scan"])
            if self.history["shodan"]:       builder.add_shodan_osint(self.history["shodan"])
            if self.history["pass_check"]:   builder.add_pass_check(self.history["pass_check"])
            if self.history["url_enum"]:     builder.add_url_enum(self.history["url_enum"])
            if self.history["web_scan"]:     builder.add_web_scan(self.history["web_scan"])
            if self.history["crack_scan"]:   builder.add_crack_res(self.history["crack_scan"])
            if self.history["vuln_scan"]:    builder.add_vuln_scan(self.history["vuln_scan"])
            
            path = builder.build()
            self.style.notify_success(f"Rapport généré avec succès : {path}")
        except Exception as e:
            self.style.notify_error(f"Erreur lors de la génération du rapport : {e}")
        
        self.pause()

    # ─────────────────────────────────────────────
    # BOUCLE PRINCIPALE
    # ─────────────────────────────────────────────

    def run(self):
        while True:
            self.clear_screen()
            self.style.print_banner()

            print("  [1]  Scan Réseau (ARP Discovery)")
            print("  [2]  Scan de Ports (TCP Connect + Banner Grab)")
            print("  [3]  OSINT - Shodan")
            print("  [4]  OSINT - Password Breach Check (HIBP)")
            print("  [5]  WEB   - URL Enum / DirBuster")
            print("  [6]  VULN  - Recherche CVE (NVD v2)")
            print("  [7]  VULN  - Scan Automatique (Ports + CVE)")
            print("  [8]  CRACK - Hash Cracker (Multi-coeurs)")
            print("  [9]  WEB   - Scanner Complet (XSS, SQLi, SSTI)")
            print("  [10] GÉNÉRER RAPPORT FINAL")
            print("  [0]  Quitter")
            print("-" * 50)

            try:
                choice = input(" PenOps > ").strip()

                dispatch = {
                    "1": self.menu_network_scan,
                    "2": self.menu_port_scan,
                    "3": self.menu_shodan,
                    "4": self.menu_pass_check,
                    "5": self.menu_url_enum,
                    "6": self.menu_cve_search,
                    "7": self.menu_vuln_scan,
                    "8": self.menu_hash_crack,
                    "9": self.menu_web_scan,
                    "10": self.menu_generate_report,
                }

                if choice in dispatch:
                    dispatch[choice]()
                elif choice == "0":
                    print("\n[*] Fermeture de PenOps. À bientôt.")
                    break
                else:
                    self.style.notify_warning("Choix invalide.")
                    time.sleep(1)

            except KeyboardInterrupt:
                print("\n[!] Retour au menu...")
                time.sleep(1)


if __name__ == "__main__":
    app = PenopsShell()
    app.run()
