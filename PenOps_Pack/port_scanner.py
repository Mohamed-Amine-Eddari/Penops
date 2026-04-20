"""
Module: port_scanner.py
Description: Scanneur de ports TCP multi-threadé avec banner grabbing.

REFACTOR v2:
  - Ajout du banner grabbing (sondes HTTP/SMTP/FTP/SSH) pour extraire
    les versions réelles des services — INDISPENSABLE pour VulnScanner.
  - Extraction regex des couples (produit, version) : "Apache/2.4.41" → "Apache 2.4.41"
  - Signature display_results() corrigée pour accepter un paramètre 'target'.
  - Résolution DNS une seule fois (pas à chaque port).
  - Gestion propre des exceptions (plus de bare except).
"""

import re
import socket
import concurrent.futures
from datetime import datetime
from typing import List, Dict, Optional, Iterable
from tool_style import ToolStyle


# Sondes par port : certaines services parlent en premier (SSH/FTP),
# d'autres attendent une requête (HTTP).
PROBES: Dict[int, bytes] = {
    21:   b"",                           # FTP envoie sa bannière à la connexion
    22:   b"",                           # SSH envoie sa bannière à la connexion
    23:   b"",                           # Telnet
    25:   b"EHLO penops\r\n",            # SMTP
    80:   b"HEAD / HTTP/1.0\r\n\r\n",
    110:  b"",                           # POP3
    143:  b"",                           # IMAP
    443:  b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8443: b"HEAD / HTTP/1.0\r\n\r\n",
}

# Patterns pour extraire produit + version depuis une bannière.
# Ordre important : les plus spécifiques en premier.
VERSION_PATTERNS = [
    (r"(Apache)[\s/]([\d.]+)",              "Apache"),
    (r"(nginx)[\s/]([\d.]+)",               "nginx"),
    (r"(Microsoft-IIS)[\s/]([\d.]+)",       "IIS"),
    (r"(OpenSSH)[_\s]([\d.]+[a-z]?\d*)",    "OpenSSH"),
    (r"(vsftpd)\s([\d.]+)",                 "vsftpd"),
    (r"(ProFTPD)\s([\d.]+)",                "ProFTPD"),
    (r"(Exim)\s([\d.]+)",                   "Exim"),
    (r"(Postfix)",                          "Postfix"),
    (r"(Dovecot)",                          "Dovecot"),
]


class PortScanner:
    """Scanner TCP connect() multi-threadé avec banner grabbing."""

    def __init__(self, timeout: float = 0.5, threads: int = 100,
                 banner_timeout: float = 1.0) -> None:
        """
        Args:
            timeout        : Timeout de connexion TCP (0.5s par défaut, rapide sur LAN)
            threads        : Workers parallèles (100 = équilibre débit/stabilité)
            banner_timeout : Temps d'attente de la bannière après connexion
        """
        self.style = ToolStyle()
        self.timeout = timeout
        self.threads = threads
        self.banner_timeout = banner_timeout

    # ─────────────────────────────────────────────
    # BANNER GRABBING
    # ─────────────────────────────────────────────

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        """
        Récupère la bannière d'un service après connexion TCP réussie.

        Stratégie :
          1. Sonde spécifique au port si connue (SSH/FTP/HTTP/SMTP...)
          2. Si rien reçu → fallback HTTP (couvre les ports non-standards 3000, 8000, 8888...)
        """
        try:
            sock.settimeout(self.banner_timeout)
            probe = PROBES.get(port, b"")

            # Étape 1 : sonde par défaut ou écoute passive
            if probe:
                sock.sendall(probe)
            data = b""
            try:
                data = sock.recv(2048)
            except (socket.timeout, socket.error):
                data = b""

            # Étape 2 : fallback HTTP si rien reçu (ports non référencés)
            if not data and not probe:
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = sock.recv(2048)
                except (socket.timeout, socket.error):
                    return ""

            return data.decode("utf-8", errors="ignore").strip()
        except OSError:
            return ""

    @staticmethod
    def _extract_version(service: str, banner: str) -> str:
        """
        Parse la bannière pour en extraire 'Produit Version'.
        Retourne au minimum le nom du service si rien n'est reconnu.
        """
        if not banner:
            return service

        for pattern, _label in VERSION_PATTERNS:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                # Certains patterns n'ont qu'un groupe (ex: Postfix)
                if len(match.groups()) >= 2:
                    return f"{match.group(1)} {match.group(2)}"
                return match.group(1)

        # Fallback : première ligne de la bannière, tronquée
        first_line = banner.split("\n")[0].strip()
        return first_line[:80] if first_line else service

    # ─────────────────────────────────────────────
    # SCAN UNITAIRE
    # ─────────────────────────────────────────────

    def scan_port(self, ip: str, port: int) -> Optional[Dict]:
        """Teste un port et récupère sa bannière s'il est ouvert."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            if sock.connect_ex((ip, port)) != 0:
                return None

            # Résolution du nom de service via /etc/services
            try:
                service = socket.getservbyport(port)
            except OSError:
                service = "unknown"

            banner = self._grab_banner(sock, port)
            version = self._extract_version(service, banner)

            return {
                "port":    port,
                "service": service,
                "banner":  banner[:120],     # Tronqué pour l'affichage
                "version": version,
            }
        except socket.error:
            return None
        finally:
            sock.close()

    # ─────────────────────────────────────────────
    # SCAN PARALLÈLE
    # ─────────────────────────────────────────────

    def _resolve(self, target: str) -> Optional[str]:
        """Résout le nom de domaine une seule fois avant le scan."""
        try:
            return socket.gethostbyname(target)
        except socket.gaierror:
            self.style.notify_error(f"Résolution DNS impossible pour : {target}")
            return None

    def scan(self, target: str, ports_list: Iterable[int]) -> List[Dict]:
        """
        Scanne une liste de ports en parallèle.

        Args:
            target     : IP ou nom de domaine
            ports_list : Itérable de ports à tester (ex: range(1, 1025))
        """
        ip = self._resolve(target)
        if not ip:
            return []

        ports = list(ports_list)
        self.style.notify_info(f"Cible : {target} ({ip}) | Ports : {len(ports)} | Threads : {self.threads}")

        open_ports: List[Dict] = []
        start = datetime.now()

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_port, ip, p): p for p in ports}

            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                except Exception as e:
                    self.style.notify_debug(f"Erreur worker : {e}")
                    continue
                if result:
                    open_ports.append(result)
                    self.style.notify_found(
                        f"Port {result['port']:>5} ouvert — {result['version']}"
                    )

        duration = (datetime.now() - start).total_seconds()
        self.style.notify_info(f"Scan terminé en {duration:.2f}s — {len(open_ports)} port(s) ouvert(s).")

        open_ports.sort(key=lambda x: x["port"])
        return open_ports

    # ─────────────────────────────────────────────
    # AFFICHAGE
    # ─────────────────────────────────────────────

    def display_results(self, open_ports: List[Dict], target: Optional[str] = None) -> None:
        """
        Affiche le tableau des ports découverts.

        FIX v2 : accepte un 'target' optionnel pour compatibilité avec main.py.
        """
        title = f"PORTS OUVERTS{' — ' + target if target else ''}"
        self.style.print_section(title)

        if not open_ports:
            self.style.notify_warning("Aucun port ouvert trouvé.")
            return

        rows = [
            (p["port"], p["service"], p["version"], "OUVERT")
            for p in open_ports
        ]
        self.style.print_table(
            headers=["Port", "Service", "Version détectée", "Statut"],
            rows=rows,
            title=f"{len(open_ports)} service(s) exposé(s)"
        )


# ─────────────────────────────────────────────────────────────
# TESTS AUTONOMES
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        scanner = PortScanner()
        print("\n--- TEST : Port Scanner v2 (avec banner grabbing) ---")
        target = input("IP/Domaine cible (ex: scanme.nmap.org) > ").strip()
        if target:
            results = scanner.scan(target, range(1, 1025))
            scanner.display_results(results, target)
    except KeyboardInterrupt:
        print("\n[!] Scan interrompu.")
