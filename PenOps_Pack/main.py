"""
Fichier: main.py
Description: Point d'entrée CLI du framework PenOps.
             Menu principal qui orchestre les modules spécialisés.

REFACTOR v2:
  - Appels alignés avec les nouvelles signatures (display_results, etc.).
  - Blocs try/except plus précis (KeyboardInterrupt distinct des erreurs runtime).
  - Mode mangling exposé dans le menu hash cracker.
  - Enregistrement universel de l'historique pour le rapport consolidé.

AJOUT v2.2 — Usage Tracker:
  - Chaque utilisation d'outil est loggée dans logs/usage_log.json.
  - Enregistrement : timestamp, outil, cible, statut (success/error/interrupted), durée, résumé.
  - Nouveau menu [11] : consulter l'historique + stats.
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

from tool_style       import ToolStyle
from network_scanner  import NetworkScanner
from port_scanner     import PortScanner
from shodan_scan      import ShodanScanner
from passpwnd         import BreachChecker
from url_enum         import UrlEnum
from cve_search       import CVESearcher
from cve_scan         import VulnScanner
from hashcracker      import HashCracker
from web_vuln_scanner import WebVulnScanner
from pdf_report       import PenOpsReportBuilder
from usage_tracker    import UsageTracker


class PenopsShell:
    """Menu principal CLI."""

    def __init__(self):
        self.style   = ToolStyle()
        self.tracker = UsageTracker()

        # État global de la session : stocke les résultats de chaque module
        # pour permettre la génération d'un rapport PDF consolidé en fin de session.
        self.history = {
            "target"      : None,
            "network_scan": None,
            "port_scan"   : None,
            "shodan"      : None,
            "pass_check"  : None,
            "url_enum"    : None,
            "vuln_scan"   : None,
            "crack_scan"  : None,
            "web_scan"    : None,
        }

    @staticmethod
    def clear_screen():
        os.system("cls" if os.name == "nt" else "clear")

    @staticmethod
    def pause():
        print()
        input("Appuyez sur ENTRÉE pour revenir au menu...")

    # ─────────────────────────────────────────────
    # ACTIONS (Gestionnaires de menus)
    # ─────────────────────────────────────────────

    def menu_network_scan(self):
        print("\n--- [1] SCAN RÉSEAU (ARP Discovery) ---")
        target = input("Plage IP (ex: 192.168.1.0/24) > ").strip()
        if not target:
            self.pause()
            return

        ctx = self.tracker.start("network_scan", target)
        try:
            scanner = NetworkScanner()
            results = scanner.scan(target)
            scanner.display_results(results)
            self.history["network_scan"] = results
            if not self.history["target"]:
                self.history["target"] = target

            host_count = len(results) if results else 0
            ctx.finish(status="success", summary=f"{host_count} hôte(s) découvert(s)")

        except KeyboardInterrupt:
            self.style.notify_warning("Scan interrompu.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_port_scan(self):
        print("\n--- [2] SCAN DE PORTS ---")
        target = input("IP/Domaine cible > ").strip()
        if not target:
            self.pause()
            return

        ctx = self.tracker.start("port_scan", target)
        try:
            scanner = PortScanner()
            results = scanner.scan(target, range(1, 1025))
            scanner.display_results(results, target)
            self.history["port_scan"] = results
            self.history["target"]    = target

            open_count = sum(1 for r in results if r.get("state") == "open") if results else 0
            ctx.finish(status="success", summary=f"{open_count} port(s) ouverts sur 1024")

        except KeyboardInterrupt:
            self.style.notify_warning("Scan interrompu.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_shodan(self):
        print("\n--- [3] OSINT SHODAN ---")
        scanner = ShodanScanner()
        if scanner.authenticate():
            target = input("IP cible > ").strip()
            if not target:
                self.pause()
                return

            ctx = self.tracker.start("shodan", target)
            try:
                res = scanner.scan_ip(target)
                if res:
                    self.history["shodan"] = res
                    self.history["target"] = target
                    ports = res.get("ports", [])
                    ctx.finish(status="success", summary=f"{len(ports)} port(s) OSINT trouvés")
                else:
                    ctx.finish(status="error", summary="Aucune donnée retournée")
            except KeyboardInterrupt:
                ctx.finish(status="interrupted", summary="Interrompu")
            except Exception as e:
                ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_pass_check(self):
        print("\n--- [4] CHECKER DE MOT DE PASSE ---")
        pwd = input("Mot de passe à tester : ").strip()
        if not pwd:
            self.pause()
            return

        # Masquage du mot de passe dans le log (pas d'enregistrement en clair)
        masked = pwd[:2] + "*" * max(0, len(pwd) - 4) + pwd[-2:] if len(pwd) > 4 else "****"
        ctx = self.tracker.start("pass_check", masked)
        try:
            checker = BreachChecker()
            count   = checker.check_password(pwd)
            checker.display_results(pwd, count)
            self.history["pass_check"] = {"password": pwd, "count": count, "pwned": count > 0}

            if count > 0:
                ctx.finish(status="success", summary=f"PWNED — {count} fuite(s)")
            else:
                ctx.finish(status="success", summary="Mot de passe sain")

        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_url_enum(self):
        print("\n--- [5] ÉNUMÉRATION WEB (DirBuster) ---")
        url = input("URL cible > ").strip()
        if not url:
            self.pause()
            return

        if not url.startswith("http"):
            url = "http://" + url

        wlist = input("Wordlist (Entrée = liste intégrée) > ").strip() or None
        ctx   = self.tracker.start("url_enum", url)
        try:
            scanner = UrlEnum()
            results = scanner.scan(url, wlist)
            scanner.display_results(results)

            formatted_results = {
                "target"     : url,
                "found_count": len(results),
                "results"    : [{"url": u, "status": s, "label": scanner._status_label(s)}
                                for u, s in results],
            }
            self.history["url_enum"] = formatted_results
            self.history["target"]   = url

            ctx.finish(status="success", summary=f"{len(results)} chemin(s) découvert(s)")

        except KeyboardInterrupt:
            self.style.notify_warning("Scan interrompu.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_cve_search(self):
        print("\n--- [6] RECHERCHE CVE (NVD v2) ---")
        print("1. Recherche par ID (ex: CVE-2021-44228)")
        print("2. Recherche par produit (ex: Apache 2.4)")
        choice   = input("Choix > ").strip()
        searcher = CVESearcher()

        if choice == "1":
            cve_id = input("ID CVE > ").strip()
            if cve_id:
                ctx = self.tracker.start("cve_search", cve_id)
                try:
                    result = searcher.search_by_id(cve_id)
                    searcher.display_cve(result)
                    found = result is not None
                    ctx.finish(
                        status="success" if found else "error",
                        summary="CVE trouvé" if found else "CVE introuvable"
                    )
                except Exception as e:
                    ctx.finish(status="error", summary=str(e)[:80])

        elif choice == "2":
            prod = input("Produit > ").strip()
            if prod:
                ctx = self.tracker.start("cve_search", prod)
                try:
                    items = list(searcher.search_by_product(prod))
                    for item in items:
                        searcher.display_cve(item)
                    ctx.finish(status="success", summary=f"{len(items)} CVE(s) pour {prod}")
                except Exception as e:
                    ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_vuln_scan(self):
        print("\n--- [7] SCAN DE VULNÉRABILITÉS COMPLET ---")
        target = input("IP/Domaine cible > ").strip()
        if not target:
            self.pause()
            return

        ctx = self.tracker.start("vuln_scan", target)
        try:
            scanner = VulnScanner()
            report  = scanner.analyze_target(target)
            scanner.display_report(report)
            self.history["vuln_scan"] = report
            self.history["target"]    = target

            vuln_count = len(report.get("vulnerabilities", [])) if report else 0
            ctx.finish(status="success", summary=f"{vuln_count} vulnérabilité(s) détectée(s)")

        except KeyboardInterrupt:
            self.style.notify_warning("Analyse interrompue.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            ctx.finish(status="error", summary=str(e)[:80])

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

        short_hash = target_hash[:16] + "..." if len(target_hash) > 16 else target_hash
        ctx = self.tracker.start("hash_crack", short_hash)
        try:
            cracker = HashCracker()
            results = cracker.crack(target_hash, wlist, use_mangling=mangling)

            if results and target_hash in results:
                self.history["crack_scan"] = {
                    "hash": target_hash, "plain": results[target_hash], "status": "SUCCESS"
                }
                ctx.finish(status="success", summary="Hash cracké avec succès")
            else:
                self.history["crack_scan"] = {
                    "hash": target_hash, "plain": "N/A", "status": "FAILED"
                }
                ctx.finish(status="error", summary="Hash non trouvé dans la wordlist")

        except KeyboardInterrupt:
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_web_scan(self):
        print("\n--- [9] SCANNER WEB COMPLET (XSS, SQLi, SSTI) ---")
        url = input("URL cible > ").strip()
        if not url:
            self.pause()
            return

        if not url.startswith("http"):
            url = "http://" + url

        ctx = self.tracker.start("web_scan", url)
        try:
            scanner = WebVulnScanner()
            results = scanner.scan(url)
            self.history["web_scan"] = results
            self.history["target"]   = url

            vuln_total = 0
            if isinstance(results, dict):
                for key in ("xss", "sqli", "ssti"):
                    vuln_total += len(results.get(key, []))
            ctx.finish(
                status="success",
                summary=f"{vuln_total} vulnérabilité(s) web détectée(s)"
            )

        except KeyboardInterrupt:
            self.style.notify_warning("Scan interrompu.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_generate_report(self):
        print("\n--- [10] GÉNÉRATION DU RAPPORT FINAL ---")
        if not self.history["target"] and not any(
            v for k, v in self.history.items() if k != "target" and v
        ):
            self.style.notify_error("Aucune manipulation effectuée. Impossible de générer un rapport.")
            self.pause()
            return

        target    = self.history["target"] or "PenOps_Target"
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        safe_tgt  = (target
                     .replace("://", "_").replace("/", "_")
                     .replace(":", "_").replace("\\", "_"))
        output_path = f"reports/report_{safe_tgt}_{timestamp}.pdf"

        self.style.notify_info(f"Préparation du rapport pour {target}...")

        try:
            builder = PenOpsReportBuilder(target=target, output_path=output_path)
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

    def menu_usage_history(self):
        """Affiche l'historique des utilisations et les statistiques."""
        print("\n--- [11] HISTORIQUE & STATISTIQUES D'UTILISATION ---")
        print("  [1] Historique complet (50 dernières entrées)")
        print("  [2] Statistiques par outil / cible")
        print("  [3] Les deux")
        choice = input("Choix > ").strip()

        if choice in ("1", "3"):
            self.tracker.display_history(last_n=50)
        if choice in ("2", "3"):
            self.tracker.display_stats()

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
            print("  [11] HISTORIQUE & STATS D'UTILISATION")
            print("  [0]  Quitter")
            print("-" * 50)

            try:
                choice = input(" PenOps > ").strip()

                dispatch = {
                    "1" : self.menu_network_scan,
                    "2" : self.menu_port_scan,
                    "3" : self.menu_shodan,
                    "4" : self.menu_pass_check,
                    "5" : self.menu_url_enum,
                    "6" : self.menu_cve_search,
                    "7" : self.menu_vuln_scan,
                    "8" : self.menu_hash_crack,
                    "9" : self.menu_web_scan,
                    "10": self.menu_generate_report,
                    "11": self.menu_usage_history,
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
