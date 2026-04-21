"""
Module: shodan_scan.py
Description: Client OSINT Shodan avec validation IP, rate-limiting et export.

REFACTOR v2:
  - Suppression du hack Fore_stub (prompt lisible via f-string colorama normal).
  - Validation IP stricte avant appel API (économie de crédits).
  - Chargement clé API via variable d'environnement SHODAN_API_KEY.
  - Export JSON/CSV + scan batch + recherche par query.
  - Path export absolu (relatif au module, pas au CWD).
"""

import os
import csv
import json
import time
import ipaddress
from typing import Optional, List, Dict, Any
from datetime import datetime

try:
    import shodan
    SHODAN_AVAILABLE = True
except ImportError:
    SHODAN_AVAILABLE = False

try:
    from colorama import Fore, Style
    COLORAMA = True
except ImportError:
    class _Stub:
        def __getattr__(self, _): return ""
    Fore = Style = _Stub()
    COLORAMA = False

from tool_style import ToolStyle


# Path absolu relatif au module (pas au CWD)
MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EXPORT_DIR = os.path.join(MODULE_DIR, "reports")


class ShodanScanner:
    """Interfaçage enrichi avec l'API Shodan."""

    RATE_LIMIT_DELAY = 1.0

    def __init__(self, debug: bool = False) -> None:
        self.style = ToolStyle(debug=debug)
        self.api_key: Optional[str] = None
        self.api = None
        self._last_request_time: float = 0.0

        if not SHODAN_AVAILABLE:
            self.style.notify_error(
                "Librairie 'shodan' absente. Installez-la : pip install shodan"
            )

    # ─────────────────────────────────────────────
    # AUTH
    # ─────────────────────────────────────────────

    def authenticate(self, api_key: Optional[str] = None) -> bool:
        """Ordre de résolution : param > env > saisie interactive."""
        if not SHODAN_AVAILABLE:
            return False

        if api_key:
            self.api_key = api_key.strip()
        elif os.environ.get("SHODAN_API_KEY"):
            self.api_key = os.environ["SHODAN_API_KEY"].strip()
            self.style.notify_info("Clé API chargée depuis SHODAN_API_KEY.")
        else:
            self.style.notify_info("Conseil : exportez SHODAN_API_KEY pour éviter la saisie.")
            self.api_key = input("Clé API Shodan : ").strip()

        if not self.api_key:
            self.style.notify_warning("Clé vide — opération annulée.")
            return False

        try:
            self.api = shodan.Shodan(self.api_key)
            info = self.api.info()
            self.style.notify_success(
                f"Auth OK — plan: {info.get('plan', '?')} | "
                f"crédits: {info.get('query_credits', '?')}"
            )
            return True
        except shodan.APIError as e:
            self.style.notify_error(f"Échec d'authentification : {e}")
            self.api = None
            return False

    # ─────────────────────────────────────────────
    # VALIDATION & RATE-LIMIT
    # ─────────────────────────────────────────────

    @staticmethod
    def _is_valid_ip(ip: str) -> bool:
        """Rejette IP privées, loopback, link-local (non indexées par Shodan)."""
        try:
            addr = ipaddress.ip_address(ip)
            return not (addr.is_private or addr.is_loopback or addr.is_link_local)
        except ValueError:
            return False

    def _rate_limit(self) -> None:
        elapsed = time.time() - self._last_request_time
        if elapsed < self.RATE_LIMIT_DELAY:
            time.sleep(self.RATE_LIMIT_DELAY - elapsed)
        self._last_request_time = time.time()

    # ─────────────────────────────────────────────
    # SCAN IP
    # ─────────────────────────────────────────────

    def scan_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        if not self.api:
            self.style.notify_error("Client non initialisé. Appelez authenticate() d'abord.")
            return None

        if not self._is_valid_ip(ip):
            self.style.notify_warning(f"IP ignorée : {ip} (invalide, privée ou loopback).")
            return None

        self._rate_limit()
        self.style.notify_info(f"OSINT Shodan : {ip}")

        try:
            host = self.api.host(ip)
            self._display_host(host, ip)
            return host
        except shodan.APIError as e:
            if "No information available" in str(e):
                self.style.notify_warning(f"{ip} : non indexée par Shodan.")
            else:
                self.style.notify_warning(f"Erreur Shodan pour {ip} : {e}")
            return None

    def _display_host(self, host: Dict, ip: str) -> None:
        self.style.print_section(f"SHODAN — {ip}")

        general = [
            ("Organisation", host.get("org", "-")),
            ("OS",           host.get("os", "-")),
            ("Pays",         host.get("country_name", "-")),
            ("Hostnames",    ", ".join(host.get("hostnames", [])) or "-"),
            ("Tags",         ", ".join(host.get("tags", [])) or "-"),
        ]
        self.style.print_table(["Attribut", "Valeur"], general, "Informations")

        # Ports
        port_rows = []
        for item in host.get("data", []):
            port = f"{item.get('port', '?')}/{item.get('transport', 'tcp')}"
            product = item.get("product", "")
            version = item.get("version", "")
            banner = str(item.get("data", "")).replace("\n", " ").strip()[:60]
            service = f"{product} {version}".strip() or banner
            port_rows.append((port, service or "-"))

        if port_rows:
            self.style.print_table(
                ["Port/Proto", "Service"],
                port_rows,
                f"{len(port_rows)} port(s) exposé(s)"
            )

        # CVE
        vulns = host.get("vulns", {})
        if vulns:
            vuln_rows = [(cve,) for cve in sorted(vulns.keys())]
            self.style.print_table(
                ["CVE"], vuln_rows,
                f"⚠ {len(vuln_rows)} vulnérabilité(s) publique(s)"
            )
        else:
            self.style.notify_success("Aucune CVE publique listée.")

    # ─────────────────────────────────────────────
    # BATCH + SEARCH
    # ─────────────────────────────────────────────

    def scan_batch(self, ip_list_path: str) -> List[Dict[str, Any]]:
        if not os.path.isfile(ip_list_path):
            self.style.notify_error(f"Fichier introuvable : {ip_list_path}")
            return []

        with open(ip_list_path, "r", encoding="utf-8") as f:
            ips = [l.strip() for l in f if l.strip() and not l.startswith("#")]

        self.style.notify_info(f"Batch : {len(ips)} IP(s)")
        results = []
        for i, ip in enumerate(ips, 1):
            self.style.print_progress(i, len(ips), "Batch Shodan")
            res = self.scan_ip(ip)
            if res:
                res["_target_ip"] = ip
                results.append(res)
        return results

    def search(self, query: str, max_results: int = 20) -> List[Dict]:
        if not self.api:
            self.style.notify_error("Client non initialisé.")
            return []

        self.style.notify_info(f"Query : '{query}' (max {max_results})")
        self._rate_limit()

        try:
            data = self.api.search(query, limit=max_results)
            self.style.notify_success(f"Total Shodan : {data.get('total', 0):,}")
            matches = data.get("matches", [])

            rows = [(m.get("ip_str", "?"), m.get("port", "?"),
                     m.get("org", "?"), m.get("country_name", "?"),
                     str(m.get("data", "")).replace("\n", " ").strip()[:40])
                    for m in matches]
            if rows:
                self.style.print_table(
                    ["IP", "Port", "Org", "Pays", "Bannière"],
                    rows,
                    f"Top {len(rows)} résultats"
                )
            return matches
        except shodan.APIError as e:
            self.style.notify_error(f"Erreur recherche : {e}")
            return []

    # ─────────────────────────────────────────────
    # EXPORT
    # ─────────────────────────────────────────────

    def export_results(self, results: List[Dict], fmt: str = "json") -> Optional[str]:
        if not results:
            self.style.notify_warning("Aucun résultat à exporter.")
            return None

        os.makedirs(DEFAULT_EXPORT_DIR, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = os.path.join(DEFAULT_EXPORT_DIR, f"shodan_{timestamp}.{fmt}")

        try:
            if fmt == "json":
                with open(filename, "w", encoding="utf-8") as f:
                    json.dump(results, f, indent=2, ensure_ascii=False, default=str)
            elif fmt == "csv":
                fieldnames = ["ip_str", "org", "country_name", "os", "ports"]
                with open(filename, "w", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
                    writer.writeheader()
                    for r in results:
                        r["ports"] = ", ".join(str(d.get("port", "")) for d in r.get("data", []))
                        writer.writerow(r)
            else:
                self.style.notify_error(f"Format non supporté : {fmt}")
                return None

            self.style.notify_success(f"Export : {filename}")
            return filename
        except OSError as e:
            self.style.notify_error(f"Écriture impossible : {e}")
            return None

    # ─────────────────────────────────────────────
    # BOUCLE INTERACTIVE
    # ─────────────────────────────────────────────

    def run(self) -> None:
        self.style.print_banner()
        if not self.authenticate():
            return

        cache: List[Dict] = []
        prompt = f"{Fore.CYAN}penops/shodan{Style.RESET_ALL} > "

        print("\nCommandes : [ip] | search | batch | export | q")

        while True:
            try:
                cmd = input(f"\n{prompt}").strip()
            except (KeyboardInterrupt, EOFError):
                print()
                break

            if not cmd:
                continue
            if cmd.lower() in ("q", "quit", "exit"):
                break
            elif cmd.lower() == "search":
                q = input("Query Shodan : ").strip()
                if q:
                    cache.extend(self.search(q))
            elif cmd.lower() == "batch":
                path = input("Fichier d'IPs : ").strip()
                cache.extend(self.scan_batch(path))
            elif cmd.lower() == "export":
                fmt = input("Format (json/csv) [json] : ").strip().lower() or "json"
                self.export_results(cache, fmt=fmt)
            else:
                res = self.scan_ip(cmd)
                if res:
                    cache.append(res)

        self.style.print_session_summary()


if __name__ == "__main__":
    ShodanScanner().run()
