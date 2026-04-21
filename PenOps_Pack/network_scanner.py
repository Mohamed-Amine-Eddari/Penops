"""
Module: network_scanner.py
Description: Découverte réseau ARP (Layer 2) avec enrichissement DNS multi-threadé.

REFACTOR v2:
  - Fusion de la version pédagogique et de la version "pro" (ex-networrk-scanner.py).
  - Ajout de la validation mathématique de la plage IP (ipaddress.ip_network).
  - Résolution PTR (DNS inverse) parallélisée pour identifier les hôtes.
  - Lookup vendor OUI optionnel si la librairie 'manuf' est installée.
  - display_results() utilise print_table() pour un rendu propre.
"""

import socket
import logging
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict

import scapy.all as scapy
from tool_style import ToolStyle

# Bruit Scapy IPv6 supprimé (dépréciation inutile en LAN pentest)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# Lookup vendor OUI optionnel
try:
    from manuf import manuf
    _OUI_PARSER = manuf.MacParser()
    _OUI_AVAILABLE = True
except ImportError:
    _OUI_PARSER = None
    _OUI_AVAILABLE = False


class NetworkScanner:
    """Cartographie de réseau local via broadcast ARP."""

    def __init__(self, timeout: int = 2, threads: int = 50) -> None:
        self.style = ToolStyle()
        self.timeout = timeout
        self.threads = threads

        if not _OUI_AVAILABLE:
            self.style.notify_debug("Librairie 'manuf' absente — lookup vendor désactivé.")

    # ─────────────────────────────────────────────
    # VALIDATION
    # ─────────────────────────────────────────────

    @staticmethod
    def is_valid_network(network: str) -> bool:
        """Valide la plage CIDR (ex: '192.168.1.0/24')."""
        try:
            ipaddress.ip_network(network, strict=False)
            return True
        except ValueError:
            return False

    # ─────────────────────────────────────────────
    # ENRICHISSEMENT
    # ─────────────────────────────────────────────

    @staticmethod
    def _get_hostname(ip: str) -> str:
        """Résolution DNS inverse (PTR) — retourne '-' si échec."""
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, socket.timeout):
            return "-"

    @staticmethod
    def _get_vendor(mac: str) -> str:
        """Identifie le fabricant à partir de l'OUI (3 premiers octets MAC)."""
        if _OUI_AVAILABLE and _OUI_PARSER:
            try:
                vendor = _OUI_PARSER.get_manuf(mac)
                return vendor or "-"
            except Exception:
                return "-"
        return "-"

    def _enrich(self, clients: List[Dict[str, str]]) -> List[Dict[str, str]]:
        """Ajoute hostname + vendor en parallèle (threads I/O-bound)."""
        ips = [c["ip"] for c in clients]
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            hostnames = list(pool.map(self._get_hostname, ips))

        for i, client in enumerate(clients):
            client["hostname"] = hostnames[i]
            client["vendor"] = self._get_vendor(client["mac"])
        return clients

    # ─────────────────────────────────────────────
    # SCAN
    # ─────────────────────────────────────────────

    def scan(self, ip_range: str) -> List[Dict[str, str]]:
        """
        Envoie un broadcast ARP sur la plage cible et récupère les réponses.

        Args:
            ip_range : Plage CIDR (ex: '192.168.1.0/24')
        """
        if not self.is_valid_network(ip_range):
            self.style.notify_error(f"Plage réseau invalide : {ip_range}")
            return []

        self.style.notify_info(f"Broadcast ARP sur {ip_range}...")

        try:
            # Trame Ethernet broadcast contenant une requête ARP
            answered = scapy.srp(
                scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=ip_range),
                timeout=self.timeout,
                verbose=False,
                retry=2,            # Retry utile sur WiFi chargé
            )[0]

            clients = [
                {"ip": recv.psrc, "mac": recv.hwsrc}
                for _, recv in answered
            ]

            if not clients:
                return []

            self.style.notify_info(f"Enrichissement DNS pour {len(clients)} hôte(s)...")
            return self._enrich(clients)

        except PermissionError:
            self.style.notify_error(
                "Privilèges insuffisants. Relancez avec sudo/administrateur "
                "(Scapy a besoin de sockets RAW)."
            )
            return []
        except Exception as e:
            self.style.notify_error(f"Erreur de scan ARP : {e}")
            return []

    # ─────────────────────────────────────────────
    # AFFICHAGE
    # ─────────────────────────────────────────────

    def display_results(self, results: List[Dict[str, str]]) -> None:
        """Affiche la carte du réseau triée par IP."""
        self.style.print_section("CARTE DU RÉSEAU (ARP Discovery)")

        if not results:
            self.style.notify_warning("Aucun hôte actif détecté.")
            return

        # Tri par IP numérique (et non lexicographique)
        sorted_hosts = sorted(
            results, key=lambda h: ipaddress.IPv4Address(h["ip"])
        )

        rows = [
            (h["ip"], h["mac"], h.get("hostname", "-"), h.get("vendor", "-"))
            for h in sorted_hosts
        ]
        self.style.print_table(
            headers=["IP", "MAC", "Hostname", "Vendor"],
            rows=rows,
            title=f"{len(sorted_hosts)} hôte(s) actif(s)"
        )


if __name__ == "__main__":
    scanner = NetworkScanner()
    target = input("Plage CIDR (ex: 192.168.1.0/24) > ").strip()
    if target:
        scanner.display_results(scanner.scan(target))
