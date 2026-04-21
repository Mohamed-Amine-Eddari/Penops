"""
Fichier : penops_mcp.py
Description : Serveur MCP (Model Context Protocol) pour PenOps v2.
              Expose chaque module du toolkit comme un outil MCP utilisable
              directement par Claude sans passer par le menu CLI.

Transport : stdio (Claude Desktop local)
Démarrage : python penops_mcp.py

Dépendances supplémentaires :
    pip install "mcp[cli]"

Usage Claude Desktop (claude_desktop_config.json) :
    {
      "mcpServers": {
        "penops": {
          "command": "python",
          "args": ["/chemin/vers/penops_mcp.py"]
        }
      }
    }
"""

import os
import sys
import json
import asyncio
from typing import Optional, List

# ─── Résolution des chemins (même pattern que main.py) ─────────────────────
_DIR = os.path.dirname(os.path.abspath(__file__))
if _DIR not in sys.path:
    sys.path.insert(0, _DIR)

from pydantic import BaseModel, Field, field_validator, ConfigDict
from mcp.server.fastmcp import FastMCP

# Imports PenOps (tous synchrones → wrappés dans asyncio.to_thread)
from port_scanner  import PortScanner
from passpwnd      import BreachChecker
from url_enum      import UrlEnum
from cve_search    import CVESearcher
from cve_scan      import VulnScanner
from hashcracker   import HashCracker
from xss_scanner   import XSSScanner
from pdf_report    import PenOpsReportBuilder

# network_scanner nécessite scapy (root) → import conditionnel
try:
    from network_scanner import NetworkScanner
    _NETWORK_AVAILABLE = True
except ImportError:
    _NETWORK_AVAILABLE = False

try:
    from shodan_scan import ShodanScanner
    _SHODAN_AVAILABLE = True
except ImportError:
    _SHODAN_AVAILABLE = False


# ═══════════════════════════════════════════════════════════════════════════
# SERVEUR
# ═══════════════════════════════════════════════════════════════════════════

mcp = FastMCP("penops_mcp")


# ─── Helpers ───────────────────────────────────────────────────────────────

def _fmt(data: object) -> str:
    """Sérialise proprement un objet Python en JSON lisible."""
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def _err(msg: str) -> str:
    return json.dumps({"error": msg})


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 1 — SCAN RÉSEAU ARP
# ═══════════════════════════════════════════════════════════════════════════

class NetworkScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    ip_range: str = Field(
        ...,
        description="Plage CIDR à scanner (ex: '192.168.1.0/24')",
        min_length=7,
        max_length=50,
    )
    timeout: int = Field(
        default=2,
        description="Timeout ARP en secondes (défaut: 2)",
        ge=1,
        le=10,
    )


@mcp.tool(
    name="penops_network_scan",
    annotations={
        "title": "Scan Réseau ARP (Layer 2)",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_network_scan(params: NetworkScanInput) -> str:
    """
    Découverte des hôtes actifs sur un réseau local via broadcast ARP.
    Enrichit chaque hôte avec son hostname (DNS inverse) et son fabricant (OUI).

    ⚠ Nécessite des privilèges root/administrateur (sockets RAW Scapy).

    Args:
        params.ip_range (str): Plage CIDR (ex: '192.168.1.0/24')
        params.timeout  (int): Timeout ARP en secondes

    Returns:
        JSON list of: [{ip, mac, hostname, vendor}, ...]
    """
    if not _NETWORK_AVAILABLE:
        return _err("Scapy non disponible dans cet environnement. Installez-le : pip install scapy")

    def _run():
        scanner = NetworkScanner(timeout=params.timeout)
        return scanner.scan(params.ip_range)

    try:
        results = await asyncio.to_thread(_run)
        return _fmt({"target": params.ip_range, "hosts_found": len(results), "hosts": results})
    except PermissionError:
        return _err("Privilèges insuffisants — relancez avec sudo/administrateur.")
    except Exception as e:
        return _err(f"Erreur ARP scan : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 2 — SCAN DE PORTS + BANNER GRABBING
# ═══════════════════════════════════════════════════════════════════════════

class PortScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    target: str = Field(
        ...,
        description="IP ou nom de domaine cible (ex: '192.168.1.1', 'scanme.nmap.org')",
        min_length=1,
        max_length=255,
    )
    port_start: int = Field(default=1,    description="Premier port à scanner", ge=1,  le=65535)
    port_end:   int = Field(default=1024, description="Dernier port à scanner",  ge=1,  le=65535)
    timeout:    float = Field(default=0.5, description="Timeout TCP par port (secondes)", ge=0.1, le=5.0)

    @field_validator("port_end")
    @classmethod
    def end_after_start(cls, v: int, info) -> int:
        start = info.data.get("port_start", 1)
        if v < start:
            raise ValueError("port_end doit être >= port_start")
        if v - start > 10000:
            raise ValueError("Plage max : 10 000 ports par appel")
        return v


@mcp.tool(
    name="penops_port_scan",
    annotations={
        "title": "Scan de Ports TCP + Banner Grabbing",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_port_scan(params: PortScanInput) -> str:
    """
    Scanne une plage de ports TCP en parallèle (multi-thread).
    Pour chaque port ouvert, effectue un banner grabbing afin d'extraire
    la version réelle du service — indispensable pour une recherche CVE utile.

    Args:
        params.target     (str):   Cible IP ou domaine
        params.port_start (int):   Premier port (défaut: 1)
        params.port_end   (int):   Dernier port  (défaut: 1024, max plage: 10 000)
        params.timeout    (float): Timeout TCP en secondes (défaut: 0.5)

    Returns:
        JSON: {target, ports_scanned, open_count, open_ports: [{port, service, version, banner}]}
    """
    def _run():
        scanner = PortScanner(timeout=params.timeout)
        ports   = range(params.port_start, params.port_end + 1)
        return scanner.scan(params.target, ports)

    try:
        results = await asyncio.to_thread(_run)
        return _fmt({
            "target":       params.target,
            "ports_scanned": params.port_end - params.port_start + 1,
            "open_count":   len(results),
            "open_ports":   results,
        })
    except Exception as e:
        return _err(f"Erreur port scan : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 3 — RECHERCHE CVE PAR ID
# ═══════════════════════════════════════════════════════════════════════════

class CveByIdInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    cve_id: str = Field(
        ...,
        description="Identifiant CVE exact (ex: 'CVE-2021-44228')",
        pattern=r"^CVE-\d{4}-\d{4,}$",
    )


@mcp.tool(
    name="penops_cve_by_id",
    annotations={
        "title": "Recherche CVE par identifiant (NVD v2)",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_cve_by_id(params: CveByIdInput) -> str:
    """
    Récupère les détails complets d'une CVE depuis la base NVD officielle (NIST).
    Retourne le score CVSS v3.1, la description, et la date de publication.

    Args:
        params.cve_id (str): Identifiant CVE (format: CVE-YYYY-NNNNN)

    Returns:
        JSON: {id, summary, Published, cvss} ou {"error": ...} si introuvable
    """
    def _run():
        return CVESearcher().search_by_id(params.cve_id)

    try:
        result = await asyncio.to_thread(_run)
        if not result:
            return _err(f"{params.cve_id} non trouvée dans NVD.")
        return _fmt(result)
    except Exception as e:
        return _err(f"Erreur CVE lookup : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 4 — RECHERCHE CVE PAR PRODUIT / MOT-CLÉ
# ═══════════════════════════════════════════════════════════════════════════

class CveByProductInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    keyword: str = Field(
        ...,
        description="Nom du produit/version à rechercher (ex: 'Apache 2.4.49', 'OpenSSH 8.1')",
        min_length=2,
        max_length=100,
    )
    limit: int = Field(
        default=5,
        description="Nombre maximum de CVE retournées (défaut: 5, max: 20)",
        ge=1,
        le=20,
    )


@mcp.tool(
    name="penops_cve_by_product",
    annotations={
        "title": "Recherche CVE par produit (NVD v2)",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_cve_by_product(params: CveByProductInput) -> str:
    """
    Recherche les CVE associées à un produit ou une version dans la base NVD.
    Utilisé par VulnScanner pour chaque service détecté lors d'un port scan.

    Conseil : soyez précis — 'Apache 2.4.49' donne de meilleurs résultats que 'Apache'.

    Args:
        params.keyword (str): Produit à rechercher
        params.limit   (int): Nombre max de résultats (défaut: 5)

    Returns:
        JSON: {keyword, count, results: [{id, summary, Published, cvss}]}
    """
    def _run():
        return CVESearcher().search_by_product(params.keyword, limit=params.limit)

    try:
        results = await asyncio.to_thread(_run)
        return _fmt({
            "keyword": params.keyword,
            "count":   len(results),
            "results": results,
        })
    except Exception as e:
        return _err(f"Erreur CVE search : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 5 — SCAN DE VULNÉRABILITÉS AUTOMATIQUE (Ports → Bannières → CVE)
# ═══════════════════════════════════════════════════════════════════════════

class VulnScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    target: str = Field(
        ...,
        description="IP ou domaine cible",
        min_length=1,
        max_length=255,
    )
    port_end: int = Field(
        default=1024,
        description="Borne haute des ports à scanner (1 à port_end, défaut: 1024)",
        ge=1,
        le=10000,
    )


@mcp.tool(
    name="penops_vuln_scan",
    annotations={
        "title": "Scan de vulnérabilités automatique (Ports + CVE)",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": False,   # Peut varier selon l'état du réseau
        "openWorldHint": True,
    },
)
async def penops_vuln_scan(params: VulnScanInput) -> str:
    """
    Orchestration complète : scan des ports TCP avec banner grabbing,
    puis recherche CVE NVD pour chaque service versionné détecté.

    ⚠ Opération longue (scan + N requêtes NVD avec rate-limiting).
    Préférez un port_end faible (ex: 1024) pour limiter la durée.

    Args:
        params.target   (str): Cible IP ou domaine
        params.port_end (int): Borne haute des ports (défaut: 1024)

    Returns:
        JSON: {target, summary: {ports, cves, critical}, details: [...]}
    """
    def _run():
        scanner = VulnScanner()
        return scanner.analyze_target(params.target, port_range=range(1, params.port_end + 1))

    try:
        report = await asyncio.to_thread(_run)

        # Calcul de la synthèse
        total_cves = sum(len(item.get("cves", [])) for item in report)
        critical = sum(
            1 for item in report
            for cve in item.get("cves", [])
            if _safe_float(cve.get("cvss")) >= 9.0
        )

        return _fmt({
            "target": params.target,
            "summary": {
                "ports_analyzed": len(report),
                "cves_found":     total_cves,
                "critical_cves":  critical,
            },
            "details": report,
        })
    except Exception as e:
        return _err(f"Erreur vuln scan : {e}")


def _safe_float(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 6 — ÉNUMÉRATION WEB (DirBuster)
# ═══════════════════════════════════════════════════════════════════════════

class UrlEnumInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    url: str = Field(
        ...,
        description="URL cible (ex: 'https://target.com'). Le schéma https:// est ajouté si absent.",
        min_length=4,
        max_length=500,
    )
    wordlist_path: Optional[str] = Field(
        default=None,
        description="Chemin absolu vers une wordlist personnalisée. Si absent, utilise la liste intégrée (50 entrées).",
    )
    threads: int = Field(
        default=10,
        description="Threads parallèles (défaut: 10, max: 50)",
        ge=1,
        le=50,
    )


@mcp.tool(
    name="penops_url_enum",
    annotations={
        "title": "Énumération de répertoires HTTP (DirBuster)",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_url_enum(params: UrlEnumInput) -> str:
    """
    Brute-force de répertoires et fichiers HTTP/HTTPS.
    Utilise HEAD (puis fallback GET) pour minimiser la bande passante.
    Retourne les chemins dont le code HTTP est intéressant (200, 301, 401, 403, 500...).

    Args:
        params.url           (str):           URL cible
        params.wordlist_path (Optional[str]): Wordlist personnalisée (None = liste intégrée)
        params.threads       (int):           Parallélisme (défaut: 10)

    Returns:
        JSON: {target, found_count, results: [{url, status, label}]}
    """
    def _run():
        scanner = UrlEnum(threads=params.threads)
        results = scanner.scan(params.url, params.wordlist_path)
        return [
            {"url": url, "status": status, "label": scanner._status_label(status)}
            for url, status in results
        ]

    try:
        results = await asyncio.to_thread(_run)
        return _fmt({
            "target":      params.url,
            "found_count": len(results),
            "results":     results,
        })
    except Exception as e:
        return _err(f"Erreur URL enum : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 7 — SCANNER XSS
# ═══════════════════════════════════════════════════════════════════════════

class XssScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    url: str = Field(
        ...,
        description="URL cible à analyser (ex: 'http://target.com/search?q=test'). Le schéma http:// est ajouté si absent.",
        min_length=4,
        max_length=500,
    )


@mcp.tool(
    name="penops_xss_scan",
    annotations={
        "title": "Scanner XSS (Reflected)",
        "readOnlyHint": False,   # Envoie des requêtes avec payloads
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    },
)
async def penops_xss_scan(params: XssScanInput) -> str:
    """
    Teste les vulnérabilités XSS reflected sur deux vecteurs :
      1. Paramètres GET dans l'URL
      2. Formulaires HTML (méthodes GET et POST)

    Injecte 16 payloads couvrant les contournements courants
    (attributs onerror, SVG, HTML5, obfuscation de casse).

    ⚠ À utiliser uniquement sur des cibles autorisées.

    Args:
        params.url (str): URL cible

    Returns:
        JSON: {target, vulnerabilities_found, details: [{vector, url, param?, payload}]}
    """
    def _run():
        if not params.url.startswith("http"):
            url = "http://" + params.url
        else:
            url = params.url
        scanner = XSSScanner()
        count = scanner.scan(url)
        return count

    try:
        count = await asyncio.to_thread(_run)
        return _fmt({
            "target":               params.url,
            "vulnerabilities_found": count,
            "status":               "VULNERABLE" if count > 0 else "CLEAN",
        })
    except Exception as e:
        return _err(f"Erreur XSS scan : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 8 — VÉRIFICATION MOT DE PASSE (HIBP)
# ═══════════════════════════════════════════════════════════════════════════

class BreachCheckInput(BaseModel):
    model_config = ConfigDict(extra="forbid")  # Pas de strip ici (espaces dans un mdp = intentionnel)

    password: str = Field(
        ...,
        description="Mot de passe à vérifier (jamais transmis en clair — k-anonymity SHA-1)",
        min_length=1,
        max_length=256,
    )


@mcp.tool(
    name="penops_breach_check",
    annotations={
        "title": "Vérification de mot de passe (HaveIBeenPwned)",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_breach_check(params: BreachCheckInput) -> str:
    """
    Vérifie si un mot de passe a été exposé dans des fuites publiques.
    Utilise la k-anonymity SHA-1 : seuls les 5 premiers caractères du hash
    sont envoyés à l'API HIBP — le mot de passe en clair ne quitte jamais la machine.

    Args:
        params.password (str): Mot de passe à auditer

    Returns:
        JSON: {status: "PWNED"|"CLEAN"|"ERROR", breach_count, risk_level, recommendation}
    """
    def _run():
        return BreachChecker().check_password(params.password)

    try:
        count = await asyncio.to_thread(_run)

        if count < 0:
            status = "ERROR"
            risk = "UNKNOWN"
            reco = "Erreur réseau — vérification impossible."
        elif count == 0:
            status = "CLEAN"
            risk = "LOW" if len(params.password) >= 12 else "MEDIUM"
            reco = "Non compromis. " + ("Longueur suffisante." if len(params.password) >= 12
                                        else "Longueur < 12 chars — renforcer recommandé.")
        else:
            status = "PWNED"
            risk = "CRITICAL" if count > 1000 else "HIGH"
            reco = f"Rotation immédiate requise — {count:,} fuites publiques connues."

        return _fmt({
            "status":        status,
            "breach_count":  count,
            "risk_level":    risk,
            "recommendation": reco,
        })
    except Exception as e:
        return _err(f"Erreur breach check : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 9 — CRACK DE HASH
# ═══════════════════════════════════════════════════════════════════════════

class HashCrackInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    target_hash: str = Field(
        ...,
        description="Hash à casser (ex: MD5 32 chars, SHA1 40 chars, SHA256 64 chars, NTLM 32 chars)",
        min_length=32,
        max_length=128,
    )
    wordlist_path: str = Field(
        ...,
        description="Chemin absolu vers la wordlist (ex: '/usr/share/wordlists/rockyou.txt')",
        min_length=1,
    )
    algorithm: str = Field(
        default="auto",
        description="Algorithme : 'auto' (détection auto), 'md5', 'sha1', 'sha256', 'sha512', 'ntlm'",
    )
    use_mangling: bool = Field(
        default=False,
        description="Active les règles de mutation (capitalize, +1, +123...) pour chaque mot",
    )
    salt: Optional[str] = Field(
        default=None,
        description="Sel optionnel — testé en prefix ET suffix pour chaque candidat",
    )


@mcp.tool(
    name="penops_hash_crack",
    annotations={
        "title": "Crack de Hash par dictionnaire (multi-coeurs)",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def penops_hash_crack(params: HashCrackInput) -> str:
    """
    Attaque par dictionnaire multi-coeurs sur un ou plusieurs hashs.
    Utilise ProcessPoolExecutor pour contourner le GIL — lookups O(1) sur Set.
    Supporte MD5, SHA1, SHA256, SHA512, NTLM et les hashs salés.

    ⚠ Opération potentiellement longue selon la taille de la wordlist.

    Args:
        params.target_hash   (str):            Hash à casser
        params.wordlist_path (str):            Chemin vers la wordlist
        params.algorithm     (str):            'auto' ou nom explicite
        params.use_mangling  (bool):           Active les règles de mutation
        params.salt          (Optional[str]):  Sel optionnel

    Returns:
        JSON: {target_hash, found, cleartext?, algorithm_detected, duration_hint}
    """
    def _run():
        cracker = HashCracker()
        result = cracker.crack(
            targets=params.target_hash,
            wordlist_path=params.wordlist_path,
            algorithm=params.algorithm,
            salt=params.salt,
            use_mangling=params.use_mangling,
        )
        return result

    try:
        cracked = await asyncio.to_thread(_run)
        h = params.target_hash.lower()

        if h in cracked:
            return _fmt({
                "target_hash": h,
                "found":       True,
                "cleartext":   cracked[h],
                "algorithm":   params.algorithm,
            })
        else:
            return _fmt({
                "target_hash": h,
                "found":       False,
                "cleartext":   None,
                "note":        "Non trouvé dans la wordlist fournie.",
            })
    except FileNotFoundError:
        return _err(f"Wordlist introuvable : {params.wordlist_path}")
    except Exception as e:
        return _err(f"Erreur hash crack : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 10 — OSINT SHODAN
# ═══════════════════════════════════════════════════════════════════════════

class ShodanScanInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    ip: str = Field(
        ...,
        description="IP publique cible (ex: '8.8.8.8'). Les IPs privées/loopback sont rejetées.",
        min_length=7,
        max_length=45,
    )
    api_key: Optional[str] = Field(
        default=None,
        description="Clé API Shodan. Si absent, utilise la variable d'env SHODAN_API_KEY.",
    )


class ShodanQueryInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    query: str = Field(
        ...,
        description="Query Shodan (ex: 'apache port:8080 country:MA')",
        min_length=2,
        max_length=200,
    )
    max_results: int = Field(
        default=10,
        description="Nombre max de résultats (défaut: 10, max: 50)",
        ge=1,
        le=50,
    )
    api_key: Optional[str] = Field(
        default=None,
        description="Clé API Shodan. Si absent, utilise la variable d'env SHODAN_API_KEY.",
    )


@mcp.tool(
    name="penops_shodan_ip",
    annotations={
        "title": "OSINT Shodan — Analyse d'une IP publique",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_shodan_ip(params: ShodanScanInput) -> str:
    """
    Récupère les renseignements OSINT Shodan pour une adresse IP publique :
    organisation, OS, ports exposés, bannières de services et CVE listées.

    ⚠ Nécessite une clé API Shodan (gratuite sur shodan.io).
    ⚠ Les IPs privées/loopback sont automatiquement rejetées (non indexées).

    Args:
        params.ip      (str):            IP publique cible
        params.api_key (Optional[str]):  Clé API (fallback: SHODAN_API_KEY env)

    Returns:
        JSON: {ip, org, os, country, hostnames, tags, ports, vulns}
    """
    if not _SHODAN_AVAILABLE:
        return _err("Librairie 'shodan' absente. Installez-la : pip install shodan")

    def _run():
        scanner = ShodanScanner()
        if not scanner.authenticate(api_key=params.api_key):
            return None
        return scanner.api.host(params.ip) if scanner.api else None

    try:
        host = await asyncio.to_thread(_run)
        if not host:
            return _err("Authentification Shodan échouée ou IP non indexée.")

        # Structuration propre de la réponse
        ports = [
            {
                "port":      item.get("port"),
                "transport": item.get("transport", "tcp"),
                "product":   item.get("product", ""),
                "version":   item.get("version", ""),
                "banner":    str(item.get("data", "")).strip()[:120],
            }
            for item in host.get("data", [])
        ]

        return _fmt({
            "ip":        params.ip,
            "org":       host.get("org", "-"),
            "os":        host.get("os", "-"),
            "country":   host.get("country_name", "-"),
            "hostnames": host.get("hostnames", []),
            "tags":      host.get("tags", []),
            "ports":     ports,
            "vulns":     list(host.get("vulns", {}).keys()),
        })
    except Exception as e:
        return _err(f"Erreur Shodan : {e}")


@mcp.tool(
    name="penops_shodan_search",
    annotations={
        "title": "OSINT Shodan — Recherche par query",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def penops_shodan_search(params: ShodanQueryInput) -> str:
    """
    Recherche dans l'index Shodan via une query textuelle.
    Supporte tous les filtres Shodan : port:, country:, org:, product:, os:, etc.

    Exemples de queries :
      - 'nginx country:MA'
      - 'apache port:8080 org:OVH'
      - 'default password'

    Args:
        params.query       (str):           Query Shodan
        params.max_results (int):           Nombre max de résultats (défaut: 10)
        params.api_key     (Optional[str]): Clé API Shodan

    Returns:
        JSON: {query, total_shodan, returned, results: [{ip, port, org, country, banner}]}
    """
    if not _SHODAN_AVAILABLE:
        return _err("Librairie 'shodan' absente. Installez-la : pip install shodan")

    def _run():
        scanner = ShodanScanner()
        if not scanner.authenticate(api_key=params.api_key):
            return None, 0
        matches = scanner.search(params.query, max_results=params.max_results)
        return matches

    try:
        matches = await asyncio.to_thread(_run)
        if matches is None:
            return _err("Authentification Shodan échouée.")

        results = [
            {
                "ip":      m.get("ip_str", "?"),
                "port":    m.get("port", "?"),
                "org":     m.get("org", "?"),
                "country": m.get("country_name", "?"),
                "banner":  str(m.get("data", "")).replace("\n", " ").strip()[:100],
            }
            for m in (matches or [])
        ]

        return _fmt({
            "query":    params.query,
            "returned": len(results),
            "results":  results,
        })
    except Exception as e:
        return _err(f"Erreur Shodan search : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# OUTIL 11 — GÉNÉRATION DE RAPPORT PDF
# ═══════════════════════════════════════════════════════════════════════════

class PdfReportInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    target: str = Field(
        ...,
        description="IP ou domaine audité (ex: '10.0.2.4')",
        min_length=1,
        max_length=255,
    )
    output_path: str = Field(
        default="",
        description=(
            "Chemin absolu du fichier PDF de sortie. "
            "Si vide, le rapport est créé dans /tmp/penops_<target>_<timestamp>.pdf"
        ),
        max_length=500,
    )
    operator: str = Field(
        default="PenOps Operator",
        description="Nom de l'opérateur affiché sur la page de couverture",
        max_length=100,
    )
    classification: str = Field(
        default="CONFIDENTIEL",
        description="Niveau de classification (ex: 'CONFIDENTIEL', 'TLP:RED', 'USAGE INTERNE')",
        max_length=50,
    )
    # Données des scans — chacune est optionnelle
    port_scan_json: Optional[str] = Field(
        default=None,
        description=(
            "JSON brut retourné par penops_port_scan "
            "(champ 'open_ports' de la réponse)"
        ),
    )
    vuln_scan_json: Optional[str] = Field(
        default=None,
        description=(
            "JSON brut retourné par penops_vuln_scan "
            "(champ 'details' de la réponse)"
        ),
    )
    url_enum_json: Optional[str] = Field(
        default=None,
        description="JSON brut complet retourné par penops_url_enum",
    )
    xss_scan_json: Optional[str] = Field(
        default=None,
        description="JSON brut complet retourné par penops_xss_scan",
    )


@mcp.tool(
    name="penops_generate_report",
    annotations={
        "title": "Génération de rapport PDF professionnel",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def penops_generate_report(params: PdfReportInput) -> str:
    """
    Compile les résultats de un ou plusieurs scans PenOps en un rapport PDF
    professionnel (page de couverture, résumé exécutif, tableaux de ports,
    analyse CVE colorée par sévérité, énumération web, scanner XSS).

    Workflow recommandé :
        1. penops_vuln_scan  → copier le JSON complet dans vuln_scan_json
        2. penops_url_enum   → copier le JSON complet dans url_enum_json  (optionnel)
        3. penops_xss_scan   → copier le JSON complet dans xss_scan_json  (optionnel)
        4. penops_generate_report → retourne le chemin du PDF généré

    Chaque champ *_json accepte le JSON complet tel que retourné par l'outil
    correspondant (pas besoin d'extraire un sous-champ manuellement).

    Args:
        params.target          (str): Cible auditée
        params.output_path     (str): Chemin du PDF (auto si vide)
        params.operator        (str): Nom de l'opérateur
        params.classification  (str): Niveau de classification
        params.port_scan_json  (str): JSON de penops_port_scan  (optionnel)
        params.vuln_scan_json  (str): JSON de penops_vuln_scan  (optionnel)
        params.url_enum_json   (str): JSON de penops_url_enum   (optionnel)
        params.xss_scan_json   (str): JSON de penops_xss_scan   (optionnel)

    Returns:
        JSON: {success, output_path, pages_hint, sections_included}
    """
    import datetime as _dt

    def _run():
        # ── Résolution du chemin de sortie ──
        if params.output_path:
            out = params.output_path
        else:
            ts  = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = params.target.replace("/", "_").replace(":", "_")
            out = f"/tmp/penops_{safe_target}_{ts}.pdf"

        builder = PenOpsReportBuilder(
            target         = params.target,
            output_path    = out,
            operator       = params.operator,
            classification = params.classification,
        )

        sections = []

        # ── vuln_scan (prioritaire — contient aussi les infos de ports) ──
        if params.vuln_scan_json:
            raw = json.loads(params.vuln_scan_json)
            # Accepte soit le JSON complet {target, summary, details}
            # soit directement la liste de ports
            details = raw.get("details", raw) if isinstance(raw, dict) else raw
            builder.add_vuln_scan(details)
            sections.append("vuln_scan")
        # ── port_scan seul (si pas de vuln_scan) ──
        elif params.port_scan_json:
            raw = json.loads(params.port_scan_json)
            ports = raw.get("open_ports", raw) if isinstance(raw, dict) else raw
            builder.add_port_scan(ports)
            sections.append("port_scan")

        if params.url_enum_json:
            builder.add_url_enum(json.loads(params.url_enum_json))
            sections.append("url_enum")

        if params.xss_scan_json:
            builder.add_xss_scan(json.loads(params.xss_scan_json))
            sections.append("xss_scan")

        if not sections:
            raise ValueError(
                "Aucune donnée fournie. Passez au moins un des champs "
                "*_json (vuln_scan_json, port_scan_json, url_enum_json, xss_scan_json)."
            )

        path = builder.build()
        size = os.path.getsize(path)
        return path, sections, size

    try:
        pdf_path, sections, size_bytes = await asyncio.to_thread(_run)
        return _fmt({
            "success":           True,
            "output_path":       pdf_path,
            "file_size_kb":      round(size_bytes / 1024, 1),
            "sections_included": sections,
            "message":           f"Rapport PDF généré avec succès → {pdf_path}",
        })
    except ValueError as e:
        return _err(str(e))
    except Exception as e:
        return _err(f"Erreur génération PDF : {e}")


# ═══════════════════════════════════════════════════════════════════════════
# RESOURCE — Statut du serveur
# ═══════════════════════════════════════════════════════════════════════════

@mcp.resource("penops://status")
async def server_status() -> str:
    """État des modules PenOps disponibles sur ce serveur MCP."""
    return json.dumps({
        "server":  "PenOps MCP v2",
        "modules": {
            "network_scan":    "available" if _NETWORK_AVAILABLE else "unavailable (scapy/root requis)",
            "port_scan":       "available",
            "cve_by_id":       "available (NVD v2)",
            "cve_by_product":  "available (NVD v2 — NVD_API_KEY recommandée)",
            "vuln_scan":       "available",
            "url_enum":        "available",
            "xss_scan":        "available",
            "breach_check":    "available",
            "hash_crack":      "available",
            "shodan_ip":       "available" if _SHODAN_AVAILABLE else "unavailable (pip install shodan)",
            "shodan_search":   "available" if _SHODAN_AVAILABLE else "unavailable (pip install shodan)",
            "generate_report": "available (reportlab)",
        },
        "env_vars": {
            "NVD_API_KEY":    "SET" if os.environ.get("NVD_API_KEY") else "NOT SET (mode lent : 1 req/6s)",
            "SHODAN_API_KEY": "SET" if os.environ.get("SHODAN_API_KEY") else "NOT SET",
        },
    }, indent=2)


# ═══════════════════════════════════════════════════════════════════════════
# POINT D'ENTRÉE
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    mcp.run()   # Transport stdio par défaut (Claude Desktop)
