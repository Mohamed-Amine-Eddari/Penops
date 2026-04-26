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

AJOUT v2.3 — Post-Exploitation Suite:
  - [12] SESSION SSH — Connexion paramiko vers la cible
  - [13] EXPLOITATION — Suggestions d'exploit par CVE (MSF, searchsploit, payloads)
  - [14] ENUM LOCAL   — Énumération post-exploit (LinPEAS/WinPEAS, SUID, sudo…)
  - [15] PRIVESC      — Analyse des vecteurs d'élévation de privilèges
  - [16] COLLECTE     — Exfiltration de credentials, clés SSH, configs DB
  - [17] PERSISTANCE  — Mécanismes de maintien d'accès (cron, registry, systemd…)
  - [18] COVER TRACKS — Effacement des traces (logs, historique, timestamps)
"""

import sys
import os
import time
import getpass

# ─────────────────────────────────────────────────────────────
# RÉSOLUTION ROBUSTE DES CHEMINS
# ─────────────────────────────────────────────────────────────
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

print("[*] Initialisation du framework PenOps v2...")

from tool_style       import ToolStyle
try:
    from colorama import Fore, Style
except ImportError:
    class _Stub:
        def __getattr__(self, _): return ""
    Fore = Style = _Stub()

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

# Post-exploitation modules
from shell_session   import ShellSession
from exploit         import ExploitEngine
from local_enum      import LocalEnumerator
from privesc         import PrivescEngine
from collection      import DataCollector
from persistence     import PersistenceManager
from cover_tracks    import TracksCleaner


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
            # Post-exploitation
            "session"     : None,
            "exploit"     : None,
            "local_enum"  : None,
            "privesc"     : None,
            "collect"     : None,
            "persistence" : None,
            "cover_tracks": None,
        }

    @staticmethod
    def clear_screen():
        os.system("cls" if os.name == "nt" else "clear")

    @staticmethod
    def pause():
        print()
        input(
            f"  {Fore.CYAN}↵{Style.RESET_ALL}"
            "  Appuyez sur ENTRÉE pour revenir au menu... "
        )

    @staticmethod
    def _phase(text: str) -> None:
        rest = max(2, 52 - len(text) - 4)
        print(
            f"\n {Fore.CYAN}{Style.BRIGHT}◈  {text}  "
            f"{Style.DIM}{'─' * rest}{Style.RESET_ALL}"
        )

    @staticmethod
    def _opt(num: str, name: str, desc: str) -> None:
        pad = " " * (3 - len(str(num)))
        print(
            f"  {Fore.CYAN}{Style.BRIGHT}[{num}]{Style.RESET_ALL}{pad}"
            f" {Fore.WHITE}{Style.BRIGHT}{name:<18}{Style.RESET_ALL}"
            f" {Style.DIM}{desc}{Style.RESET_ALL}"
        )

    @staticmethod
    def _menu_header(title: str) -> None:
        bar = f"{Fore.CYAN}{'─' * 54}{Style.RESET_ALL}"
        print(f"\n{bar}")
        print(f"  {Fore.CYAN}{Style.BRIGHT}{title}{Style.RESET_ALL}")
        print(f"{bar}\n")

    def _ensure_session(self) -> bool:
        """Vérifie qu'une session SSH est active, sinon avertit l'utilisateur."""
        if self.history["session"] is not None:
            return True
        self.style.notify_warning(
            "Aucune session SSH active. Configurez d'abord une session via [12]."
        )
        return False

    # ─────────────────────────────────────────────
    # RECONNAISSANCE — Menus [1]-[9]
    # ─────────────────────────────────────────────

    def menu_network_scan(self):
        self._menu_header("[ 01 ]  SCAN RÉSEAU  ·  ARP Discovery")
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
        self._menu_header("[ 02 ]  SCAN DE PORTS")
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
        self._menu_header("[ 03 ]  OSINT SHODAN")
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
        self._menu_header("[ 04 ]  BREACH CHECK  ·  HIBP k-anonymity")
        pwd = input("Mot de passe à tester : ").strip()
        if not pwd:
            self.pause()
            return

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
        self._menu_header("[ 05 ]  URL ENUM  ·  DirBuster")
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
        self._menu_header("[ 06 ]  RECHERCHE CVE  ·  NVD v2")
        self._opt("1", "Par ID",      "ex: CVE-2021-44228")
        self._opt("2", "Par produit", "ex: Apache 2.4")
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
        self._menu_header("[ 07 ]  SCAN CVE AUTO  ·  Ports → Versions → CVEs")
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
        self._menu_header("[ 08 ]  HASH CRACKER  ·  Dictionnaire")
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
        self._menu_header("[ 09 ]  SCANNER WEB  ·  XSS · SQLi · SSTI")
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
                vuln_total += results.get("xss",  {}).get("vulnerabilities_found", 0)
                vuln_total += results.get("sqli", {}).get("vulnerabilities", 0)
                vuln_total += results.get("ssti", {}).get("vulnerabilities", 0)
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

    # ─────────────────────────────────────────────
    # RAPPORT & STATS — Menus [10]-[11]
    # ─────────────────────────────────────────────

    def menu_generate_report(self):
        self._menu_header("[ 10 ]  RAPPORT PDF  ·  Rapport consolidé")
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
            # ── Reconnaissance ────────────────────────────────────────────
            if self.history["network_scan"]: builder.add_network_scan(self.history["network_scan"])
            if self.history["port_scan"]:    builder.add_port_scan(self.history["port_scan"])
            if self.history["shodan"]:       builder.add_shodan_osint(self.history["shodan"])
            if self.history["pass_check"]:   builder.add_pass_check(self.history["pass_check"])
            if self.history["url_enum"]:     builder.add_url_enum(self.history["url_enum"])
            if self.history["web_scan"]:     builder.add_web_scan(self.history["web_scan"])
            if self.history["crack_scan"]:   builder.add_crack_res(self.history["crack_scan"])
            if self.history["vuln_scan"]:    builder.add_vuln_scan(self.history["vuln_scan"])
            # ── Post-exploitation ─────────────────────────────────────────
            if self.history["exploit"]:  builder.add_postex_exploit(self.history["exploit"])
            if self.history["privesc"]:  builder.add_postex_privesc(self.history["privesc"])
            if self.history["collect"]:  builder.add_postex_collect(self.history["collect"])

            path = builder.build()
            self.style.notify_success(f"Rapport généré avec succès : {path}")
        except Exception as e:
            self.style.notify_error(f"Erreur lors de la génération du rapport : {e}")

        self.pause()

    def menu_usage_history(self):
        """Affiche l'historique des utilisations et les statistiques."""
        self._menu_header("[ 11 ]  HISTORIQUE  ·  Stats & Logs")
        self._opt("1", "Historique",    "50 dernières entrées")
        self._opt("2", "Statistiques",  "par outil / cible")
        self._opt("3", "Les deux",      "")
        choice = input("Choix > ").strip()

        if choice in ("1", "3"):
            self.tracker.display_history(last_n=50)
        if choice in ("2", "3"):
            self.tracker.display_stats()

        self.pause()

    # ─────────────────────────────────────────────
    # POST-EXPLOITATION — Menus [12]-[18]
    # ─────────────────────────────────────────────

    def menu_ssh_setup(self):
        """Configure la session SSH vers la cible post-exploitation."""
        self._menu_header("[ 12 ]  SESSION SSH")
        host = input("Hôte cible (IP/domaine) > ").strip()
        if not host:
            self.pause()
            return

        user = input("Utilisateur [root] > ").strip() or "root"
        port_str = input("Port SSH [22] > ").strip()
        port = int(port_str) if port_str.isdigit() else 22

        self._opt("1", "Mot de passe",   "authentification par mdp")
        self._opt("2", "Clé SSH privée", "authentification par clé")
        auth = input("Authentification > ").strip()

        session = ShellSession()
        ok = False

        try:
            if auth == "2":
                key_path = input("Chemin clé privée > ").strip()
                ok = session.connect_ssh(host, user, key_path=key_path, port=port)
            else:
                pwd = getpass.getpass("Mot de passe > ")
                ok = session.connect_ssh(host, user, password=pwd, port=port)
        except ImportError as e:
            self.style.notify_error(str(e))
            self.pause()
            return

        if ok:
            self.history["session"] = session
            self.history["target"]  = host
            self.style.notify_success(f"Session SSH établie : {user}@{host}:{port}")
        else:
            self.style.notify_error("Échec de connexion SSH. Vérifiez les identifiants et l'hôte.")

        self.pause()

    def menu_exploit(self):
        """Analyse les CVEs disponibles et propose des exploits (MSF, searchsploit, payloads)."""
        self._menu_header("[ 13 ]  EXPLOIT ENGINE  ·  CVE → MSF · payloads")
        if not self._ensure_session():
            self.pause()
            return

        if not self.history.get("vuln_scan"):
            self.style.notify_warning("Aucun résultat CVE disponible. Lancez d'abord un scan [7].")
            self.pause()
            return

        lhost     = input("Votre IP locale (LHOST) > ").strip() or "10.10.10.1"
        lport_str = input("Port d'écoute reverse shell [4444] > ").strip()
        lport     = int(lport_str) if lport_str.isdigit() else 4444
        platform  = input("Plateforme cible [linux/windows] > ").strip().lower() or "linux"

        ctx = self.tracker.start("exploit", self.history["session"].target)
        try:
            engine = ExploitEngine()
            cve_results = self.history["vuln_scan"].get("vulnerabilities", [])
            results = engine.analyze(cve_results, self.history["session"].target,
                                     lhost, lport, platform)
            engine.display(results)
            self.history["exploit"] = results

            ctx.finish(status="success", summary=f"{len(results)} CVE(s) analysée(s)")

        except KeyboardInterrupt:
            self.style.notify_warning("Analyse interrompue.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_local_enum(self):
        """Énumération post-exploitation locale (LinPEAS/WinPEAS, SUID, sudo, kernel...)."""
        self._menu_header("[ 14 ]  ENUM LOCALE  ·  LinPEAS / WinPEAS · SUID")
        if not self._ensure_session():
            self.pause()
            return

        run_peas = input("Lancer LinPEAS / WinPEAS ? [O/n] > ").strip().lower() != "n"
        platform = input("Plateforme [linux/windows] > ").strip().lower() or "linux"

        ctx = self.tracker.start("local_enum", self.history["session"].target)
        try:
            enumerator = LocalEnumerator(self.history["session"])
            results    = enumerator.enumerate(run_linpeas=run_peas)
            self.history["local_enum"] = results

            findings = results.get("findings", [])
            print(f"\n[+] {len(findings)} finding(s) prioritaire(s) détecté(s).")
            for f in findings[:15]:
                sev = f.get("severity", "?")
                msg = f.get("detail", "")[:80]
                print(f"  [{sev}] {msg}")

            ctx.finish(status="success", summary=f"{len(findings)} finding(s) prioritaire(s)")

        except KeyboardInterrupt:
            self.style.notify_warning("Énumération interrompue.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_privesc(self):
        """Analyse les vecteurs d'élévation de privilèges depuis les résultats d'enum."""
        self._menu_header("[ 15 ]  PRIVILEGE ESCALATION")
        if not self._ensure_session():
            self.pause()
            return

        if not self.history.get("local_enum"):
            self.style.notify_warning("Lancez d'abord l'énumération post-exploit [14].")
            self.pause()
            return

        ctx = self.tracker.start("privesc", self.history["session"].target)
        try:
            engine  = PrivescEngine(self.history["session"])
            results = engine.analyze(self.history["local_enum"])
            engine.display(results)
            self.history["privesc"] = results

            critical = sum(1 for r in results if r.get("severity") == "CRITICAL")
            ctx.finish(
                status="success",
                summary=f"{len(results)} vecteur(s) dont {critical} critique(s)"
            )

        except KeyboardInterrupt:
            self.style.notify_warning("Analyse interrompue.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_collect(self):
        """Collecte credentials, clés SSH, configs DB et secrets depuis la cible."""
        self._menu_header("[ 16 ]  COLLECTE LOOT  ·  shadow · clés SSH · .env")
        if not self._ensure_session():
            self.pause()
            return

        platform = input("Plateforme [linux/windows] > ").strip().lower() or "linux"

        ctx = self.tracker.start("collect", self.history["session"].target)
        try:
            collector = DataCollector(self.history["session"])
            loot      = collector.collect(platform=platform)
            collector.display()
            self.history["collect"] = loot

            secrets = len(loot.get("secrets", []))
            ctx.finish(status="success", summary=f"{secrets} secret(s) détecté(s)")

        except KeyboardInterrupt:
            self.style.notify_warning("Collecte interrompue.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    def menu_persistence(self):
        """Installe ou supprime des mécanismes de persistance sur la cible."""
        self._menu_header("[ 17 ]  PERSISTANCE  ·  cron · systemd · registry")
        if not self._ensure_session():
            self.pause()
            return

        print(f"  {Fore.CYAN}{Style.DIM}── Linux ──────────────────────────{Style.RESET_ALL}")
        self._opt("1", "Cron job",          "crontab -l / -e")
        self._opt("2", "Bashrc inject",     "~/.bashrc")
        self._opt("3", "SSH key",           "authorized_keys")
        self._opt("4", "Systemd service",   "ExecStart persistant")
        self._opt("5", "profile.d script",  "/etc/profile.d/")
        print(f"  {Fore.CYAN}{Style.DIM}── Windows ────────────────────────{Style.RESET_ALL}")
        self._opt("6", "Registry Run",      "HKCU/HKLM Run key")
        self._opt("7", "Schtask",           "tâche planifiée")
        self._opt("8", "Startup folder",    "dossier Startup")
        print(f"  {Fore.CYAN}{Style.DIM}── Gestion ────────────────────────{Style.RESET_ALL}")
        self._opt("9", "Voir mécanismes",   "afficher log actif")
        self._opt("0", "Cleanup all",       "suppression complète")
        choice = input("\nChoix > ").strip()

        manager = PersistenceManager(self.history["session"])
        ok = False

        if choice == "1":
            cmd      = input("Commande > ").strip()
            schedule = input("Schedule cron [* * * * *] > ").strip() or "* * * * *"
            ok = manager.add_cron(cmd, schedule)

        elif choice == "2":
            cmd  = input("Commande à injecter > ").strip()
            user = input("Utilisateur (vide = courant) > ").strip()
            ok   = manager.add_bashrc(cmd, user)

        elif choice == "3":
            pub_key = input("Clé publique SSH > ").strip()
            user    = input("Utilisateur (vide = courant) > ").strip()
            ok      = manager.add_ssh_key(pub_key, user)

        elif choice == "4":
            name = input("Nom du service > ").strip()
            cmd  = input("Commande ExecStart > ").strip()
            user = input("Utilisateur [root] > ").strip() or "root"
            ok   = manager.add_systemd_service(name, cmd, user)

        elif choice == "5":
            cmd      = input("Commande à exécuter au login > ").strip()
            filename = input("Nom du script [update.sh] > ").strip() or "update.sh"
            ok       = manager.add_profile_d(cmd, filename)

        elif choice == "6":
            name     = input("Nom de la clé Run > ").strip()
            exe_path = input("Chemin de l'exécutable > ").strip()
            hive     = input("Hive [HKCU/HKLM] > ").strip().upper() or "HKCU"
            ok       = manager.add_registry_run(name, exe_path, hive)

        elif choice == "7":
            name     = input("Nom de la tâche > ").strip()
            exe_path = input("Chemin de l'exécutable > ").strip()
            schedule = input("Schedule [ONLOGON/ONSTART/DAILY] > ").strip().upper() or "ONLOGON"
            ok       = manager.add_scheduled_task(name, exe_path, schedule)

        elif choice == "8":
            exe_path  = input("Chemin de l'exécutable > ").strip()
            link_name = input("Nom dans Startup [update.exe] > ").strip() or "update.exe"
            ok        = manager.add_startup_folder(exe_path, link_name)

        elif choice == "9":
            manager.display_log()
            self.pause()
            return

        elif choice == "0":
            results = manager.cleanup_all()
            cleaned = sum(1 for r in results if r.get("cleaned"))
            self.style.notify_success(f"{cleaned}/{len(results)} mécanisme(s) supprimé(s).")
            self.history["persistence"] = None
            self.pause()
            return

        else:
            self.style.notify_warning("Choix invalide.")
            self.pause()
            return

        if ok:
            self.history["persistence"] = {"installed": True, "target": self.history["session"].target}

        self.pause()

    def menu_cover_tracks(self):
        """Efface les traces post-exploitation sur la cible (logs, historique, timestamps)."""
        self._menu_header("[ 18 ]  COVER TRACKS  ·  logs · historique · shred")
        if not self._ensure_session():
            self.pause()
            return

        platform = input("Plateforme [linux/windows] > ").strip().lower() or "linux"

        dropped = []
        if input("Spécifier des fichiers à supprimer (payloads droppés) ? [o/N] > ").strip().lower() == "o":
            while True:
                f = input("Chemin du fichier (vide = terminer) > ").strip()
                if not f:
                    break
                dropped.append(f)

        confirm = input("\n[!] Cela effacera les logs et l'historique sur la cible. Confirmer ? [O/n] > ")
        if confirm.strip().lower() == "n":
            self.style.notify_warning("Annulé.")
            self.pause()
            return

        ctx = self.tracker.start("cover_tracks", self.history["session"].target)
        try:
            cleaner = TracksCleaner(self.history["session"])
            report  = cleaner.clean_all(platform=platform, dropped_files=dropped or None)
            cleaner.display_report()
            self.history["cover_tracks"] = report

            ok_count = sum(1 for r in report if r.get("success"))
            ctx.finish(
                status="success",
                summary=f"{ok_count}/{len(report)} action(s) de nettoyage réussies"
            )

        except KeyboardInterrupt:
            self.style.notify_warning("Nettoyage interrompu.")
            ctx.finish(status="interrupted", summary="Interrompu par l'utilisateur")
        except Exception as e:
            self.style.notify_error(f"Erreur : {e}")
            ctx.finish(status="error", summary=str(e)[:80])

        self.pause()

    # ─────────────────────────────────────────────
    # BOUCLE PRINCIPALE
    # ─────────────────────────────────────────────

    def run(self):
        while True:
            self.clear_screen()
            self.style.print_banner()

            # Badge session SSH active
            if self.history["session"] and self.history["session"].connected:
                sess = self.history["session"]
                print(
                    f"  {Fore.GREEN}{Style.BRIGHT}◉ SESSION ACTIVE{Style.RESET_ALL}"
                    f"  {Fore.WHITE}{Style.BRIGHT}{sess.username}@{sess.target}{Style.RESET_ALL}"
                    f"  {Style.DIM}SSH{Style.RESET_ALL}"
                )
                print()

            self._phase("PHASE 1 · RECONNAISSANCE")
            self._opt("1",  "Scan Réseau",    "ARP Discovery")
            self._opt("3",  "OSINT Shodan",   "ports, CVEs, org")
            self._opt("4",  "Breach Check",   "HIBP k-anonymity")

            self._phase("PHASE 2 · SCAN & ÉNUMÉRATION")
            self._opt("2",  "Scan de Ports",  "TCP Connect + Banner Grab")
            self._opt("5",  "URL Enum",       "DirBuster 2 000+ chemins")
            self._opt("6",  "Recherche CVE",  "NVD v2 par ID ou produit")
            self._opt("7",  "Scan CVE Auto",  "Ports → Versions → CVEs")
            self._opt("9",  "Scanner Web",    "XSS · SQLi · SSTI")

            self._phase("PHASE 3 · GAIN D'ACCÈS")
            self._opt("8",  "Hash Cracker",   "MD5 / SHA / NTLM / bcrypt")
            self._opt("13", "Exploit Engine", "CVE → MSF · payloads")

            self._phase("PHASE 4 · POST-EXPLOITATION")
            self._opt("12", "Session SSH",    "connexion vers la cible")
            self._opt("14", "Enum Locale",    "LinPEAS/WinPEAS · SUID")
            self._opt("15", "Privesc",        "vecteurs + commandes exactes")
            self._opt("16", "Collecte Loot",  "shadow · clés SSH · .env")

            self._phase("PHASE 5 · MAINTIEN D'ACCÈS")
            self._opt("17", "Persistance",    "cron · systemd · registry")

            self._phase("PHASE 6 · EFFACEMENT DES TRACES")
            self._opt("18", "Cover Tracks",   "logs · historique · shred")

            self._phase("UTILITAIRES")
            self._opt("10", "Rapport PDF",    "rapport final consolidé")
            self._opt("11", "Historique",     "stats & logs d'utilisation")
            self._opt("0",  "Quitter",        "")

            print(f"\n{Fore.CYAN}{'─' * 54}{Style.RESET_ALL}")

            try:
                choice = input(
                    f" {Fore.CYAN}{Style.BRIGHT}▶{Style.RESET_ALL}"
                    f"  PenOps {Fore.CYAN}>{Style.RESET_ALL} "
                ).strip()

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
                    "12": self.menu_ssh_setup,
                    "13": self.menu_exploit,
                    "14": self.menu_local_enum,
                    "15": self.menu_privesc,
                    "16": self.menu_collect,
                    "17": self.menu_persistence,
                    "18": self.menu_cover_tracks,
                }

                if choice in dispatch:
                    dispatch[choice]()
                elif choice == "0":
                    if self.history["session"] and self.history["session"].connected:
                        self.history["session"].disconnect()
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
