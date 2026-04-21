"""
Module: url_enum.py
Description: Scanner de répertoires web haute performance.
             Utilise requests.Session() avec pooling TCP, multi-threading,
             et gère les certificats SSL auto-signés (fréquents en pentest interne).

AMÉLIORATIONS v2.1:
  - FIX: Distinction correcte des codes 401 et 403 (étaient fusionnés)
  - FIX: Validation de l'URL cible avant le scan
  - Ajout de la méthode HEAD (plus rapide, moins de bande passante) avec fallback GET
  - User-Agent aléatoire pour éviter les filtres WAF basiques
  - Barre de progression temps réel via ToolStyle
  - Export des résultats en JSON/CSV
  - Nombre de threads configurable (défaut sécurisé : 20)
  - Timeout configurable par l'utilisateur
  - Filtrage par code de statut personnalisable
  - Affichage des résultats en tableau trié par code de statut
  - Gestion du Ctrl+C propre (pas de stack trace)
"""

import os
import csv
import json
import random
import concurrent.futures
from typing import List, Tuple, Optional, Set
from datetime import datetime
from urllib.parse import urlparse

import requests
import urllib3

from tool_style import ToolStyle

# Désactivation des alertes SSL (standard en pentest — cibles avec certs auto-signés)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ─────────────────────────────────────────────
# CONSTANTES
# ─────────────────────────────────────────────

import os as _os
DEFAULT_EXPORT_DIR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "reports")

# Wordlist intégrée (fallback si aucun dictionnaire fourni)
BUILTIN_WORDLIST = [
    "admin", "administrator", "login", "signin", "dashboard", "panel",
    "config", "configuration", "backup", "backups", "db", "database",
    "uploads", "upload", "files", "file", "assets", "static",
    "api", "api/v1", "api/v2", "api/v3", "graphql", "rest",
    ".git", ".git/config", ".env", ".env.local", ".env.production",
    "server-status", "server-info", "status", "health", "healthz",
    "robots.txt", "sitemap.xml", "sitemap.json", "crossdomain.xml",
    "phpinfo.php", "info.php", "test.php", "debug.php",
    "wp-admin", "wp-login.php", "wp-config.php",  # WordPress
    "joomla", "administrator/index.php",            # Joomla
    "phpmyadmin", "pma", "mysql",                  # DBs
    "jenkins", "jenkins/login", "sonar",            # DevOps
    "actuator", "actuator/health", "actuator/env",  # Spring Boot
    ".DS_Store", "Thumbs.db",                       # Fuite de métadonnées
    "CHANGELOG", "README", "README.md",
]

# Pool de User-Agents pour la rotation (évite les filtres WAF basiques)
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edge/124.0.0.0",
    "curl/8.7.1",  # Certains endpoints API n'acceptent que curl
]

# Codes HTTP considérés comme "intéressants" par défaut
INTERESTING_STATUS_CODES: Set[int] = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500}


class UrlEnum:
    """Moteur de découverte de répertoires et fichiers HTTP/HTTPS par brute-force."""

    def __init__(self, threads: int = 20, timeout: float = 5.0,
                 rotate_ua: bool = True, debug: bool = False) -> None:
        """
        Args:
            threads   : Nombre de threads parallèles (défaut: 20, max recommandé: 50)
            timeout   : Timeout par requête en secondes (défaut: 5)
            rotate_ua : Active la rotation du User-Agent (défaut: True)
            debug     : Active les messages de debug
        """
        self.style = ToolStyle(debug=debug)
        self.threads = min(threads, 100)  # Plafond de sécurité pour ne pas DoS la cible
        self.timeout = timeout
        self.rotate_ua = rotate_ua

        # Session HTTP persistante — réutilise les connexions TCP (HTTP keep-alive)
        self.session = requests.Session()
        self._set_user_agent()

        # Adaptateur avec pool de connexions dimensionné pour les threads
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=self.threads,
            pool_maxsize=self.threads,
            max_retries=0  # Pas de retry auto — on gère manuellement
        )
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def _set_user_agent(self) -> None:
        """Définit un User-Agent (aléatoire si rotate_ua=True)."""
        ua = random.choice(USER_AGENTS) if self.rotate_ua else USER_AGENTS[0]
        self.session.headers.update({"User-Agent": ua})

    # ─────────────────────────────────────────────
    # VALIDATION
    # ─────────────────────────────────────────────

    @staticmethod
    def _validate_url(url: str) -> Optional[str]:
        """
        Valide et normalise l'URL cible.
        Ajoute le schéma https:// si absent.

        Returns:
            URL normalisée, ou None si invalide.
        """
        if not url:
            return None

        # Ajout du schéma si manquant
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        parsed = urlparse(url)
        if not parsed.netloc:
            return None  # Pas de domaine/IP reconnu

        return url.rstrip("/")

    # ─────────────────────────────────────────────
    # REQUÊTE UNITAIRE
    # ─────────────────────────────────────────────

    def check_path(self, base_url: str, path: str) -> Optional[Tuple[str, int]]:
        """
        Sonde un chemin HTTP avec une requête HEAD (puis GET en fallback).
        
        Stratégie :
          1. HEAD : léger, rapide, pas de corps de réponse transmis
          2. Si HEAD retourne 405 (méthode non autorisée) → fallback GET
        
        Args:
            base_url: URL de base (ex: https://target.com)
            path    : Chemin à tester (ex: admin/login)

        Returns:
            Tuple (url_complète, code_http) si intéressant, None sinon.
        """
        url = f"{base_url}/{path.lstrip('/')}"

        # Rotation du User-Agent à chaque requête si activée
        if self.rotate_ua:
            self._set_user_agent()

        try:
            # Tentative HEAD d'abord (sans télécharger le corps)
            response = self.session.head(
                url,
                timeout=self.timeout,
                allow_redirects=False,
                verify=False
            )

            # Fallback GET si HEAD refusé ou non implémenté par le serveur
            if response.status_code == 405:
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    allow_redirects=False,
                    verify=False
                )

            status = response.status_code

            # FIX: Retourne le code réel (401 et 403 sont distincts)
            if status in INTERESTING_STATUS_CODES:
                return (url, status)

            return None

        except requests.exceptions.Timeout:
            # Timeout silencieux — normal en pentest sur réseaux lents
            return None
        except requests.exceptions.ConnectionError:
            # Hôte injoignable sur ce chemin — normal
            return None
        except requests.exceptions.RequestException as e:
            self.style.notify_debug(f"Erreur réseau sur {url}: {e}")
            return None

    # ─────────────────────────────────────────────
    # SCAN PRINCIPAL
    # ─────────────────────────────────────────────

    def scan(self, target_url: str, wordlist_path: Optional[str] = None,
             status_filter: Optional[Set[int]] = None) -> List[Tuple[str, int]]:
        """
        Exécute l'énumération multi-threadée de répertoires HTTP.

        Args:
            target_url   : URL cible (ex: https://target.com)
            wordlist_path: Chemin vers un dictionnaire (None = liste intégrée)
            status_filter: Set de codes HTTP à inclure (None = tous les intéressants)

        Returns:
            Liste triée de tuples (url, code_http) — résultats détectés.
        """
        # Validation et normalisation de l'URL
        validated_url = self._validate_url(target_url)
        if not validated_url:
            self.style.notify_error(f"URL invalide : '{target_url}'. Exemple valide : https://target.com")
            return []

        target_url = validated_url
        active_filter = status_filter or INTERESTING_STATUS_CODES

        # Chargement du dictionnaire
        paths_to_test = self._load_wordlist(wordlist_path)
        if not paths_to_test:
            return []

        self.style.notify_info(
            f"Cible : {target_url} | Payloads : {len(paths_to_test)} | "
            f"Threads : {self.threads} | Timeout : {self.timeout}s"
        )

        found_urls: List[Tuple[str, int]] = []
        completed = 0

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                # Soumission de tous les futurs
                futures = {
                    executor.submit(self.check_path, target_url, path): path
                    for path in paths_to_test
                }

                for future in concurrent.futures.as_completed(futures):
                    completed += 1
                    self.style.print_progress(completed, len(paths_to_test), "Énumération")

                    result = future.result()
                    if result:
                        url, status = result
                        # Application du filtre de statuts
                        if status in active_filter:
                            found_urls.append(result)
                            self._print_finding(url, status)

        except KeyboardInterrupt:
            # FIX: Arrêt propre sur Ctrl+C — pas de stack trace
            print()  # Saut de ligne après la barre de progression
            self.style.notify_warning("Scan interrompu par l'utilisateur (Ctrl+C).")
            self.style.notify_info(f"Résultats partiels : {len(found_urls)} trouvés avant interruption.")

        # Tri des résultats par code HTTP pour faciliter la lecture
        found_urls.sort(key=lambda x: x[1])
        return found_urls

    def _load_wordlist(self, wordlist_path: Optional[str]) -> List[str]:
        """
        Charge le dictionnaire depuis un fichier ou utilise la liste intégrée.
        
        Returns:
            Liste de chemins à tester (vide si erreur critique).
        """
        if not wordlist_path:
            self.style.notify_info(
                f"Aucun dictionnaire fourni. Utilisation de la liste intégrée "
                f"({len(BUILTIN_WORDLIST)} entrées)."
            )
            return BUILTIN_WORDLIST

        if not os.path.isfile(wordlist_path):
            self.style.notify_warning(
                f"Dictionnaire introuvable : {wordlist_path}. "
                f"Fallback sur la liste intégrée."
            )
            return BUILTIN_WORDLIST

        try:
            with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                paths = [line.strip() for line in f if line.strip() and not line.startswith("#")]

            if not paths:
                self.style.notify_error("Le dictionnaire est vide.")
                return []

            self.style.notify_success(f"Dictionnaire chargé : {len(paths)} entrées ({wordlist_path})")
            return paths

        except OSError as e:
            self.style.notify_error(f"Erreur de lecture du dictionnaire : {e}")
            return []

    def _print_finding(self, url: str, status: int) -> None:
        """Affiche une découverte avec le bon niveau de criticité visuelle."""
        print()  # Saut de ligne pour ne pas écraser la barre de progression
        if status == 200:
            self.style.notify_found(f"[200 OK]       {url}")
        elif status in (201, 204):
            self.style.notify_success(f"[{status}]         {url}")
        elif status in (301, 302, 307, 308):
            self.style.notify_info(f"[{status} Redirect] {url}")
        elif status == 401:
            self.style.notify_warning(f"[401 Auth Req] {url}")  # FIX: 401 distinct de 403
        elif status == 403:
            self.style.notify_warning(f"[403 Forbidden]{url}")
        elif status == 405:
            self.style.notify_info(f"[405 Method]   {url}")
        elif status == 500:
            self.style.notify_error(f"[500 Error]    {url}")
        else:
            self.style.notify_info(f"[{status}]          {url}")

    # ─────────────────────────────────────────────
    # AFFICHAGE RÉSULTATS
    # ─────────────────────────────────────────────

    def display_results(self, results: List[Tuple[str, int]]) -> None:
        """Affiche le rapport final structuré en tableau."""
        self.style.print_section("RAPPORT D'ÉNUMÉRATION HTTP")

        if not results:
            self.style.notify_warning("Aucune ressource sensible détectée.")
            return

        # Tri par code HTTP puis par URL
        sorted_results = sorted(results, key=lambda x: (x[1], x[0]))

        rows = [(url, str(status), self._status_label(status)) for url, status in sorted_results]
        self.style.print_table(
            ["URL", "Code", "Signification"],
            rows,
            f"Ressources Découvertes ({len(results)} total)"
        )

        # Compteurs par code
        from collections import Counter
        counts = Counter(status for _, status in results)
        count_rows = [(str(code), str(n), self._status_label(code)) for code, n in sorted(counts.items())]
        self.style.print_table(["Code HTTP", "Occurrences", "Signification"], count_rows, "Répartition")

    @staticmethod
    def _status_label(status: int) -> str:
        """Retourne une description courte d'un code HTTP."""
        labels = {
            200: "✓ Accessible",
            201: "✓ Créé",
            204: "✓ Pas de contenu",
            301: "→ Redirection permanente",
            302: "→ Redirection temporaire",
            307: "→ Redirection temporaire",
            308: "→ Redirection permanente",
            401: "🔐 Authentification requise",
            403: "⛔ Accès interdit",
            405: "⚠ Méthode non autorisée",
            500: "💥 Erreur serveur",
        }
        return labels.get(status, "?")

    # ─────────────────────────────────────────────
    # EXPORT
    # ─────────────────────────────────────────────

    def export_results(self, results: List[Tuple[str, int]], target_url: str,
                       fmt: str = "json") -> Optional[str]:
        """
        Exporte les résultats en JSON ou CSV.

        Args:
            results   : Liste des tuples (url, status)
            target_url: URL cible (utilisée pour nommer le fichier)
            fmt       : "json" ou "csv"

        Returns:
            Chemin du fichier exporté, ou None si échec.
        """
        if not results:
            self.style.notify_warning("Aucun résultat à exporter.")
            return None

        os.makedirs(DEFAULT_EXPORT_DIR, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        # Nettoyage du domaine pour le nom de fichier
        domain = urlparse(target_url).netloc.replace(":", "_").replace(".", "_")
        filename = os.path.join(DEFAULT_EXPORT_DIR, f"urlenum_{domain}_{timestamp}.{fmt}")

        try:
            if fmt == "json":
                data = [{"url": url, "status": status, "label": self._status_label(status)}
                        for url, status in results]
                with open(filename, "w", encoding="utf-8") as f:
                    json.dump({"target": target_url, "scan_date": timestamp,
                               "total": len(results), "results": data}, f, indent=2)

            elif fmt == "csv":
                with open(filename, "w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerow(["URL", "Code HTTP", "Signification"])
                    for url, status in results:
                        writer.writerow([url, status, self._status_label(status)])
            else:
                self.style.notify_error(f"Format non supporté : {fmt}")
                return None

            self.style.notify_success(f"Export : {filename}")
            return filename

        except OSError as e:
            self.style.notify_error(f"Impossible d'écrire l'export : {e}")
            return None

    # ─────────────────────────────────────────────
    # BOUCLE INTERACTIVE
    # ─────────────────────────────────────────────

    def run(self) -> None:
        """Boucle d'exécution interactive."""
        self.style.print_banner()

        try:
            target = input("\nURL cible (ex: https://target.com) : ").strip()
            wordlist = input("Dictionnaire (laisser vide = liste intégrée) : ").strip() or None
            threads_input = input(f"Threads (défaut: {self.threads}) : ").strip()
            if threads_input.isdigit():
                self.threads = min(int(threads_input), 100)

            results = self.scan(target, wordlist_path=wordlist)
            self.display_results(results)

            if results:
                export = input("\nExporter les résultats ? (json/csv/non) [json] : ").strip().lower()
                if export in ("json", "csv"):
                    self.export_results(results, target, fmt=export)
                elif export in ("", "json"):
                    self.export_results(results, target, fmt="json")

        except KeyboardInterrupt:
            print()
            self.style.notify_info("Session terminée.")

        self.style.print_session_summary()


if __name__ == "__main__":
    scanner = UrlEnum(threads=20, timeout=5.0, rotate_ua=True, debug=False)
    scanner.run()
