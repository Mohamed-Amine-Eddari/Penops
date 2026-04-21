"""
Module: cve_search.py
Description: Client CVE officiel via l'API NVD v2 du NIST.

REFACTOR v2:
  - Migration CIRCL → NVD v2 (officiel, maintenu, cvss v3.1 inclus).
  - Rate-limiting automatique (5 req/30s sans clé, 50 req/30s avec clé).
  - Support optionnel de la clé API (variable d'env NVD_API_KEY).
  - Parser unifié : renvoie toujours le même format dict quel que soit v2/v3/v3.1.
  - Session réutilisée + retry sur 5xx/429.
"""

import os
import time
import requests
from typing import List, Dict, Optional
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from tool_style import ToolStyle


class CVESearcher:
    """Client NVD v2 (https://nvd.nist.gov/developers/vulnerabilities)."""

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Rate limits officiels NVD
    DELAY_NO_KEY = 6.0   # 5 req / 30s → 1 req / 6s
    DELAY_KEY    = 0.6   # 50 req / 30s → 1 req / 0.6s

    def __init__(self, api_key: Optional[str] = None) -> None:
        self.style = ToolStyle()

        # Priorité : param explicite > variable d'environnement
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self._delay = self.DELAY_KEY if self.api_key else self.DELAY_NO_KEY
        self._last_request = 0.0

        self.session = requests.Session()
        retries = Retry(total=3, backoff_factor=2,
                        status_forcelist=[429, 500, 502, 503, 504])
        self.session.mount("https://", HTTPAdapter(max_retries=retries))

        headers = {"User-Agent": "Penops-Toolkit/2.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        self.session.headers.update(headers)

        if not self.api_key:
            self.style.notify_debug(
                "NVD_API_KEY absente — mode lent (1 req/6s). "
                "Obtenez une clé gratuite sur https://nvd.nist.gov/developers/request-an-api-key"
            )

    # ─────────────────────────────────────────────
    # RATE LIMITING
    # ─────────────────────────────────────────────

    def _throttle(self) -> None:
        """Respecte le rate limit NVD."""
        elapsed = time.time() - self._last_request
        if elapsed < self._delay:
            time.sleep(self._delay - elapsed)
        self._last_request = time.time()

    # ─────────────────────────────────────────────
    # PARSER NVD → format uniforme
    # ─────────────────────────────────────────────

    @staticmethod
    def _parse_vulnerability(vuln: Dict) -> Dict:
        """
        Convertit une entrée NVD v2 en dict uniforme :
            {id, summary, Published, cvss}
        """
        cve = vuln.get("cve", {})

        # Description EN (prioritaire)
        descriptions = cve.get("descriptions", [])
        summary = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "Aucune description disponible."
        )

        # CVSS : v3.1 > v3.0 > v2
        metrics = cve.get("metrics", {})
        cvss_score: Optional[float] = None
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metric_key in metrics and metrics[metric_key]:
                cvss_score = metrics[metric_key][0].get("cvssData", {}).get("baseScore")
                break

        return {
            "id":        cve.get("id", "N/A"),
            "summary":   summary,
            "Published": cve.get("published", "Inconnue")[:10],  # Date seulement
            "cvss":      cvss_score if cvss_score is not None else "N/A",
        }

    # ─────────────────────────────────────────────
    # RECHERCHE PAR ID
    # ─────────────────────────────────────────────

    def search_by_id(self, cve_id: str) -> Optional[Dict]:
        """
        Recherche une CVE précise par son identifiant.

        Args:
            cve_id : ex. 'CVE-2021-44228'
        """
        self.style.notify_info(f"Recherche NVD : {cve_id}...")
        self._throttle()

        try:
            response = self.session.get(
                self.BASE_URL,
                params={"cveId": cve_id},
                timeout=15
            )
            if response.status_code == 403:
                self.style.notify_warning(
                    "NVD API : accès refusé (HTTP 403). "
                    "Définissez NVD_API_KEY pour lever la restriction. "
                    "Clé gratuite : https://nvd.nist.gov/developers/request-an-api-key"
                )
                return None
            if response.status_code != 200:
                self.style.notify_error(f"NVD a répondu HTTP {response.status_code}")
                return None

            data = response.json()
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                self.style.notify_warning(f"Aucune info pour {cve_id}.")
                return None

            return self._parse_vulnerability(vulns[0])

        except requests.RequestException as e:
            self.style.notify_error(f"Erreur réseau : {e}")
            return None

    # ─────────────────────────────────────────────
    # RECHERCHE PAR MOT-CLÉ
    # ─────────────────────────────────────────────

    def search_by_product(self, keyword: str, limit: int = 10) -> List[Dict]:
        """
        Recherche textuelle (keywordSearch).
        Attention : NVD ne fait pas de fuzzy-matching — sois précis.
        """
        self.style.notify_info(f"Recherche NVD : '{keyword}' (max {limit})...")
        self._throttle()

        try:
            response = self.session.get(
                self.BASE_URL,
                params={
                    "keywordSearch": keyword,
                    "resultsPerPage": min(limit, 2000),  # NVD max = 2000
                },
                timeout=20
            )
            if response.status_code == 403:
                self.style.notify_warning(
                    "NVD API : accès refusé (HTTP 403). "
                    "Définissez NVD_API_KEY pour lever la restriction."
                )
                return []
            if response.status_code != 200:
                self.style.notify_error(f"NVD a répondu HTTP {response.status_code}")
                return []

            data = response.json()
            vulns = data.get("vulnerabilities", [])
            parsed = [self._parse_vulnerability(v) for v in vulns]
            # Tri par CVSS décroissant avant de tronquer
            def _score(c):
                try: return float(c.get("cvss") or 0)
                except (TypeError, ValueError): return 0.0
            parsed.sort(key=_score, reverse=True)
            return parsed[:limit]

        except requests.RequestException as e:
            self.style.notify_error(f"Erreur réseau : {e}")
            return []

    # ─────────────────────────────────────────────
    # AFFICHAGE
    # ─────────────────────────────────────────────

    def display_cve(self, cve: Optional[Dict]) -> None:
        """Affichage formaté avec code couleur par gravité CVSS."""
        if not cve:
            return

        cve_id = cve.get("id", "N/A")
        summary = cve.get("summary", "")
        published = cve.get("Published", "Inconnue")

        try:
            score = float(cve.get("cvss", 0)) if cve.get("cvss") != "N/A" else 0.0
        except (ValueError, TypeError):
            score = 0.0

        print("-" * 70)
        if score >= 9.0:
            self.style.notify_error(f"CRITIQUE | {cve_id} | CVSS: {score}/10")
        elif score >= 7.0:
            self.style.notify_warning(f"ÉLEVÉE   | {cve_id} | CVSS: {score}/10")
        elif score > 0:
            self.style.notify_info(f"MOYENNE  | {cve_id} | CVSS: {score}/10")
        else:
            self.style.notify_info(f"INCONNU  | {cve_id} | CVSS: N/A")

        print(f"Publiée  : {published}")
        print(f"\n{summary[:500]}")
        if len(summary) > 500:
            print("[...]")
        print("-" * 70)


if __name__ == "__main__":
    searcher = CVESearcher()
    while True:
        print("\n[1] Par ID  [2] Par produit  [0] Quitter")
        choice = input("> ").strip()
        if choice == "1":
            cve_id = input("CVE ID : ").strip()
            if cve_id:
                searcher.display_cve(searcher.search_by_id(cve_id))
        elif choice == "2":
            kw = input("Produit : ").strip()
            if kw:
                for r in searcher.search_by_product(kw):
                    searcher.display_cve(r)
        elif choice == "0":
            break
