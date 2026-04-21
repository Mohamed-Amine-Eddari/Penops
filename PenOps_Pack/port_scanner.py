"""
Module: port_scanner.py
Description: Scanneur de ports TCP multi-threadé avec banner grabbing.

REFACTOR v3:
  - VERSION_PATTERNS étendu : vsftpd entre parenthèses, SSH générique,
    MySQL, PostgreSQL, Redis, Samba, BIND, PureFTPd, Sendmail...
  - Extraction dédiée du header HTTP 'Server:' (nginx/Apache sur port 80/443).
  - Détection de garbage (Telnet, rexec, binaire) : ratio non-ASCII > 20 %
    + liste de bannières inutiles connues (HTTP/1.x 200, "Where are you?", etc.)
  - Fallback HTTP sur ports non référencés avec headers complets.
  - version=None quand la bannière est inexploitable (bloque toute recherche CVE).
"""

import re
import socket
import concurrent.futures
from datetime import datetime
from typing import List, Dict, Optional, Iterable

from tool_style import ToolStyle


PROBES: Dict[int, bytes] = {
    21:    b"",
    22:    b"",
    23:    b"",
    25:    b"EHLO penops\r\n",
    80:    b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    110:   b"",
    143:   b"",
    443:   b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    587:   b"EHLO penops\r\n",
    3306:  b"",
    5432:  b"",
    6379:  b"PING\r\n",
    8080:  b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8443:  b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
}

# (regex, produit_forcé) — None = utiliser le groupe capturé
VERSION_PATTERNS = [
    # HTTP Server header — priorité absolue
    (r"Server:\s*([^\r\n]{3,80})",                 "__SERVER_HEADER__"),
    # Web
    (r"Apache[\s/]([\d.]+)",                        "Apache"),
    (r"nginx[\s/]([\d.]+)",                         "nginx"),
    (r"Microsoft-IIS[\s/]([\d.]+)",                 "IIS"),
    (r"lighttpd[\s/]([\d.]+)",                      "lighttpd"),
    (r"OpenResty[\s/]([\d.]+)",                     "OpenResty"),
    (r"Tomcat[\s/]([\d.]+)",                        "Tomcat"),
    # FTP (parenthèses optionnelles + tous formats)
    (r"\(?vsftpd\)?[\s/]*([\d.]+)",                 "vsftpd"),
    (r"ProFTPD[\s/]*([\d.]+)",                      "ProFTPD"),
    (r"Pure-FTPd",                                  "Pure-FTPd"),
    (r"wu-ftpd[\s/]*([\d.]+)",                      "wu-ftpd"),
    (r"FileZilla Server[\s/]*([\d.]+)",             "FileZilla Server"),
    # SSH
    (r"OpenSSH[_\s]([\d.]+p?\d*)",                  "OpenSSH"),
    (r"SSH-[\d.]+-([a-zA-Z][a-zA-Z0-9_-]+)[\s_]*([\d.]*)", "__SSH_GENERIC__"),
    # SMTP
    (r"ESMTP\s+(Postfix)(?:\s*\(([^)]+)\))?",       "__ESMTP_PRODUCT__"),
    (r"Postfix",                                    "Postfix"),
    (r"Exim[\s/]*([\d.]+)",                         "Exim"),
    (r"Sendmail[\s/]*([\d.]+)",                     "Sendmail"),
    (r"Microsoft.*ESMTP.*MAIL Service",             "Exchange SMTP"),
    # Bases de données
    (r"MySQL[\s/]*([\d.]+)",                        "MySQL"),
    (r"([\d.]+(?:-[\d.]+)?)-MariaDB",               "MariaDB"),
    (r"MariaDB[\s/]*([\d.]+)",                      "MariaDB"),
    (r"PostgreSQL\s+([\d.]+)",                      "PostgreSQL"),
    (r"MongoDB[\s/]*([\d.]+)",                      "MongoDB"),
    (r"\+PONG",                                     "Redis"),
    (r"redis_version:([\d.]+)",                     "Redis"),
    # Autres
    (r"Dovecot",                                    "Dovecot"),
    (r"Samba[\s/]*([\d.]+)",                        "Samba"),
    (r"ISC BIND[\s/]*([\d.]+)",                     "BIND"),
    (r"Cisco IOS[\s/]*([\d.]+)?",                   "Cisco IOS"),
]

_USELESS = re.compile(
    r"^(HTTP/[\d.]+ \d{3}|Where are you\??|domain|sunrpc|netbios-ssn"
    r"|microsoft-ds|shell|login|exec|\d+\s*)$",
    re.IGNORECASE,
)
_GARBAGE_RATIO = 0.20


class PortScanner:

    def __init__(self, timeout: float = 0.5, threads: int = 100,
                 banner_timeout: float = 1.5) -> None:
        self.style = ToolStyle()
        self.timeout = timeout
        self.threads = threads
        self.banner_timeout = banner_timeout

    @staticmethod
    def _is_garbage(banner: str) -> bool:
        if not banner:
            return True
        non_print = sum(1 for c in banner if ord(c) < 32 and c not in "\r\n\t")
        if non_print / max(len(banner), 1) > _GARBAGE_RATIO:
            return True
        first = banner.split("\n")[0].strip()
        return bool(_USELESS.match(first))

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        try:
            sock.settimeout(self.banner_timeout)
            probe = PROBES.get(port, b"")
            if probe:
                sock.sendall(probe)
            data = b""
            try:
                data = sock.recv(4096)
            except (socket.timeout, socket.error):
                pass
            if not data and not probe:
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
                    data = sock.recv(4096)
                except (socket.timeout, socket.error):
                    return ""
            return data.decode("utf-8", errors="replace").strip()
        except OSError:
            return ""

    # Normalisation des noms de produits dans les headers Server:
    _SERVER_ALIASES = {
        "microsoft-iis": "IIS",
        "openresty":     "OpenResty",
    }

    @staticmethod
    def _parse_server_header(raw: str) -> Optional[str]:
        """'Apache/2.4.41 (Ubuntu)' → 'Apache 2.4.41' | 'Microsoft-IIS/10.0' → 'IIS 10.0'"""
        raw = raw.strip()
        m = re.match(r"([a-zA-Z][a-zA-Z0-9_.-]+)[\s/]([\d.]+)", raw)
        if m:
            product = m.group(1)
            version = m.group(2)
            # Normalise les alias connus
            normalized = PortScanner._SERVER_ALIASES.get(product.lower(), product)
            return f"{normalized} {version}"
        m2 = re.match(r"([a-zA-Z][a-zA-Z0-9_.-]+)", raw)
        if m2:
            product = m2.group(1)
            return PortScanner._SERVER_ALIASES.get(product.lower(), product)
        return None

    @staticmethod
    def _extract_version(service: str, banner: str) -> Optional[str]:
        """
        Extrait 'Produit Version' exploitable depuis la bannière.
        Retourne None si bannière garbage ou aucun produit reconnu.
        """
        if PortScanner._is_garbage(banner):
            return None

        for pattern, tag in VERSION_PATTERNS:
            m = re.search(pattern, banner, re.IGNORECASE)
            if not m:
                continue

            if tag == "__SERVER_HEADER__":
                return PortScanner._parse_server_header(m.group(1))

            if tag == "__SSH_GENERIC__":
                product = m.group(1)
                ver = m.group(2) if len(m.groups()) >= 2 and m.group(2) else ""
                return f"{product} {ver}".strip()

            if tag == "__ESMTP_PRODUCT__":
                return m.group(1)  # Juste "Postfix" — la version OS entre parenth. n'est pas un numéro de CVE

            # Standard : tag forcé + groupe 1 optionnel
            ver = m.group(1).strip() if m.lastindex and m.group(1) else ""
            return f"{tag} {ver}".strip() if ver else tag

        return None

    def scan_port(self, ip: str, port: int) -> Optional[Dict]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            if sock.connect_ex((ip, port)) != 0:
                return None
            try:
                service = socket.getservbyport(port)
            except OSError:
                service = "unknown"
            banner  = self._grab_banner(sock, port)
            version = self._extract_version(service, banner)
            return {"port": port, "service": service,
                    "banner": banner[:200], "version": version}
        except socket.error:
            return None
        finally:
            sock.close()

    def _resolve(self, target: str) -> Optional[str]:
        """Extrait l'hôte d'une URL et résout l'IP."""
        from urllib.parse import urlparse
        
        # 1. Nettoyage de la cible (URL -> host)
        clean_target = target.strip()
        if "://" in clean_target:
            clean_target = urlparse(clean_target).netloc
        
        # 2. Suppression du port si présent (ex: host:50234)
        if ":" in clean_target:
            clean_target = clean_target.split(":")[0]
            
        try:
            return socket.gethostbyname(clean_target)
        except socket.gaierror:
            self.style.notify_error(f"DNS échoué : {clean_target}")
            return None

    def scan(self, target: str, ports_list: Iterable[int]) -> List[Dict]:
        ip = self._resolve(target)
        if not ip:
            return []
        ports = list(ports_list)
        self.style.notify_info(
            f"Cible : {target} ({ip}) | Ports : {len(ports)} | Threads : {self.threads}"
        )
        open_ports: List[Dict] = []
        start = datetime.now()

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_port, ip, p): p for p in ports}
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                except Exception:
                    continue
                if result:
                    open_ports.append(result)
                    display = result["version"] or f"[{result['service']}]"
                    self.style.notify_found(f"Port {result['port']:>5} — {display}")

        elapsed = (datetime.now() - start).total_seconds()
        self.style.notify_info(
            f"Scan terminé en {elapsed:.2f}s — {len(open_ports)} port(s) ouvert(s)."
        )
        open_ports.sort(key=lambda x: x["port"])
        return open_ports

    def display_results(self, open_ports: List[Dict],
                        target: Optional[str] = None) -> None:
        self.style.print_section(
            f"PORTS OUVERTS{' — ' + target if target else ''}"
        )
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert trouvé.")
            return
        rows = [(p["port"], p["service"], p["version"] or "—", "OUVERT")
                for p in open_ports]
        self.style.print_table(
            ["Port", "Service", "Version détectée", "Statut"],
            rows,
            f"{len(open_ports)} service(s) exposé(s)",
        )


if __name__ == "__main__":
    try:
        s = PortScanner()
        t = input("IP/Domaine > ").strip()
        if t:
            s.display_results(s.scan(t, range(1, 1025)), t)
    except KeyboardInterrupt:
        print("\n[!] Interrompu.")
