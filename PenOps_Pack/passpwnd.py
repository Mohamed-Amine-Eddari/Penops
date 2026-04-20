"""
Module: passpwnd.py
Description: Audit de mots de passe via HaveIBeenPwned (k-anonymity).

REFACTOR v2:
  - Session HTTP persistante + retry exponentiel (429/5xx).
  - Mode batch parallèle pour auditer des dumps de credentials.
  - Mode interactif sécurisé (getpass — pas d'écho écran).
  - API rétro-compatible : check_password(pwd) → int (inchangé).
"""

import hashlib
import getpass
import requests
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Union, Tuple
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from tool_style import ToolStyle


class BreachChecker:
    """Audit de mots de passe via l'API pwnedpasswords (k-anonymity SHA-1)."""

    BASE_URL = "https://api.pwnedpasswords.com/range/"

    def __init__(self, max_workers: int = 10) -> None:
        self.style = ToolStyle()
        self.max_workers = max_workers

        # Session réutilisée entre requêtes (pool TCP + retries)
        self.session = requests.Session()
        retries = Retry(
            total=5,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
        )
        self.session.mount("https://", HTTPAdapter(max_retries=retries))
        self.session.headers.update({"User-Agent": "Penops-Toolkit/2.0"})

    # ─────────────────────────────────────────────
    # K-ANONYMITY
    # ─────────────────────────────────────────────

    @staticmethod
    def _split_hash(password: str) -> Tuple[str, str]:
        """Calcule SHA-1 et découpe en (prefix 5 chars, suffix reste)."""
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        return sha1[:5], sha1[5:]

    # ─────────────────────────────────────────────
    # API PUBLIQUE — rétro-compatible avec main.py
    # ─────────────────────────────────────────────

    def check_password(self, password: str) -> int:
        """
        Vérifie un mot de passe — API historique (conservée pour main.py).

        Returns:
            -1 en cas d'erreur réseau, sinon le nombre d'apparitions dans les fuites.
        """
        prefix, suffix = self._split_hash(password)
        try:
            response = self.session.get(f"{self.BASE_URL}{prefix}", timeout=5)
            if response.status_code != 200:
                self.style.notify_error(f"Erreur API : HTTP {response.status_code}")
                return -1

            # Parsing paresseux (générateur) : ~800 lignes par prefix
            for line in response.text.splitlines():
                h, count = line.split(":", 1)
                if h == suffix:
                    return int(count)
            return 0

        except requests.RequestException as e:
            self.style.notify_error(f"Erreur de connexion : {e}")
            return -1

    # ─────────────────────────────────────────────
    # API ÉTENDUE — audit single / batch
    # ─────────────────────────────────────────────

    def audit_single(self, password: str) -> Dict[str, Union[str, int]]:
        """Version enrichie : retourne un dictionnaire complet."""
        count = self.check_password(password)
        status = "ERROR" if count < 0 else "SUCCESS"
        return {"password": password, "count": count, "status": status}

    def audit_batch(self, passwords: List[str]) -> List[Dict]:
        """Audit parallèle d'une liste de mots de passe."""
        self.style.notify_info(f"Audit parallèle de {len(passwords)} mot(s) de passe...")
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            return list(pool.map(self.audit_single, passwords))

    # ─────────────────────────────────────────────
    # AFFICHAGE — rétro-compatible
    # ─────────────────────────────────────────────

    def display_results(self, password: str, count: int) -> None:
        """Signature historique conservée : (password, count)."""
        print("-" * 60)
        if count > 0:
            self.style.notify_error(f"COMPROMIS : '{password}' vu {count:,} fois dans des fuites publiques.")
            print("   → Recommandation : rotation immédiate.")
        elif count == 0:
            self.style.notify_success(f"CLEAN : '{password}' absent des bases de fuites connues.")
        else:
            self.style.notify_warning(f"Erreur réseau lors de la vérification de '{password}'.")

        if len(password) < 12:
            self.style.notify_warning("Longueur < 12 caractères (en dessous du seuil recommandé).")
        print("-" * 60)

    # ─────────────────────────────────────────────
    # MODE INTERACTIF SÉCURISÉ
    # ─────────────────────────────────────────────

    def interactive_secure_mode(self) -> None:
        """Saisie masquée (getpass) pour éviter le shoulder-surfing."""
        self.style.notify_info("Mode sécurisé : les entrées ne s'affichent pas.")
        while True:
            try:
                pwd = getpass.getpass("\n[?] Mot de passe (Ctrl+C pour quitter) : ")
                if pwd:
                    count = self.check_password(pwd)
                    self.display_results(pwd, count)
            except KeyboardInterrupt:
                print()
                break


if __name__ == "__main__":
    checker = BreachChecker()
    checker.style.print_banner()
    checker.interactive_secure_mode()
