"""
Module: cve_search.py
Description: Moteur de recherche de vulnérabilités (CVE) connecté à l'API NVD v2 du NIST.
             - CVSS v3.1 : scores plus récents et précis
             - CWE : type de faiblesse (ex: Injection SQL, Buffer Overflow)
             - Vecteur d'attaque : Network / Local / Physical
             - Gestion du rate limit sans clé API (5 req / 30s)
"""

import time
import re
import requests
from tool_style import ToolStyle


class CVESearcher:
    """
    Classe "Client API NVD v2".
    Encapsule les requêtes vers l'API officielle du NIST (National Vulnerability Database).
    """

    def __init__(self, api_key=None):
        self.style = ToolStyle()
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.headers = {"User-Agent": "Penops-Toolkit/1.0"}

        # L'API NVD est strictement limitée sans clé : 5 requêtes / 30 secondes.
        # Avec une clé gratuite (nvd.nist.gov/developers/request-an-api-key) : 50 req / 30s.
        if api_key:
            self.headers["apiKey"] = api_key
            self.rate_limit_delay = 0.6
        else:
            self.rate_limit_delay = 6.0

    # =========================================================================
    # REQUÊTE INTERNE
    # =========================================================================

    def _make_request(self, params):
        """
        Envoie une requête à l'API NVD avec respect du rate limit.
        time.sleep() bloque l'exécution entre deux requêtes pour ne pas dépasser le quota.
        Sans ça, la NVD renvoie HTTP 403 et on est bloqué 30s.
        """
        time.sleep(self.rate_limit_delay)
        try:
            response = requests.get(self.base_url, params=params,
                                    headers=self.headers, timeout=15)
            if response.status_code == 200:
                # La NVD encapsule les résultats dans une clé 'vulnerabilities'
                return response.json().get('vulnerabilities', [])
            elif response.status_code == 403:
                self.style.notify_error("Rate limit NVD atteint. Patientez 30s ou obtenez une clé API.")
            else:
                self.style.notify_error(f"Erreur API NVD : {response.status_code}")
            return []
        except requests.RequestException as e:
            # Gestion des pannes réseau (DNS, coupure internet, etc.)
            self.style.notify_error(f"Erreur de connexion : {e}")
            return []

    # =========================================================================
    # MÉTHODES DE RECHERCHE
    # =========================================================================

    def search_by_id(self, cve_id):
        """Trouve une faille précise par son identifiant (ex: CVE-2021-44228)."""
        self.style.notify_info(f"Recherche NVD pour {cve_id}...")
        results = self._make_request({"cveId": cve_id})
        # La réponse est une liste, on veut juste le 1er élément (unique pour un ID précis)
        return results[0].get('cve') if results else None

    def search_by_keyword(self, keyword):
        """Recherche par mot-clé (ex: "OpenSSH 6.6", "Apache 2.4")."""
        self.style.notify_info(f"Recherche NVD : '{keyword}'...")
        results = self._make_request({"keywordSearch": keyword, "resultsPerPage": 10})
        return [r.get('cve') for r in results if r.get('cve')]

    def search_by_product(self, keyword):
        """Alias pour compatibilité avec l'ancienne version."""
        return self.search_by_keyword(keyword)

    def search_from_banner(self, banner):
        """
        Nettoie une bannière brute et lance une recherche par mot-clé.
        Retourne [] directement si la bannière est inexploitable
        sans faire de requête NVD inutile.
        """
        keyword = self._clean_banner(banner)
        if not keyword:
            return []
        self.style.notify_info(f"Bannière nettoyée : '{keyword}'")
        return self.search_by_keyword(keyword)

    def _clean_banner(self, banner):
        if not banner:
            return ""

        # Reconnaissance Redis
        if re.match(r'^(-ERR|\+OK|\*\d)', banner):
            return "Redis"

        # Bannière HTTP pure → inutilisable
        if re.match(r'^HTTP/\d+\.\d+\s+\d+', banner):
            return ""

        # Noms génériques retournés par getservbyport quand le banner grabbing échoue.
        # Trop vagues pour NVD → ramènent des CVEs sans rapport (1999, faux positifs).
        GENERIC_NAMES = {
                # Protocoles réseau génériques
                "ftp", "ftp-data", "smtp", "smtps", "pop3", "pop3s",
                "imap", "imap2", "imaps", "imap3", "domain", "dns",
                "http", "https", "http-alt", "http-proxy",
                "ssh", "telnet", "sftp", "ftps",
                # Noms de services Windows/Linux génériques
                "netbios-ssn", "netbios-ns", "netbios-dgm",
                "microsoft-ds", "smb", "cifs",
                "ldap", "ldaps", "kerberos", "kpasswd",
                "mysql", "mssql", "postgres", "oracle",
                "rdp", "vnc", "x11",
                "snmp", "snmptrap", "ntp",
                "rpc", "sunrpc", "msrpc",
                "ipp", "lpd", "printer",
                "sip", "sips", "rtsp",
                "exec", "login", "shell", "finger", "whois",
                "tftp", "bootps", "bootpc", "dhcp",
                # Valeurs de fallback du code
                "inconnu", "unknown", "",
                # Codes de statut seuls
                "domain",
            }
        if banner.lower().strip() in GENERIC_NAMES:
            return ""

        # Retire les préfixes de protocole (ex: "SSH-2.0-", "FTP-1.0-")
        banner = re.sub(r'^(SSH|FTP|SMTP|POP3|IMAP)-\d+\.\d+-?', '', banner, flags=re.IGNORECASE)
        # Retire les codes de statut HTTP/FTP (ex: "220 ", "200 OK")
        banner = re.sub(r'^\d{3}\s+\w*\s*', '', banner)
        # Extrait le champ "Server:" si présent (ex: "Server: Apache/2.4.49")
        server_match = re.search(r'Server:\s*(\S+)', banner, re.IGNORECASE)
        if server_match:
            banner = server_match.group(1)
        # Remplace underscores et slashes par des espaces (ex: "OpenSSH_8.2" → "OpenSSH 8.2")
        banner = re.sub(r'[_/]+', ' ', banner)
        # Retire les infos OS entre parenthèses (ex: "(Ubuntu)")
        banner = re.sub(r'\(.*?\)', '', banner)
        # Normalise les espaces
        banner = re.sub(r'\s+', ' ', banner).strip()
        # Garde les 2 premiers tokens : nom + version
        parts = banner.split()
        return ' '.join(parts[:2]) if len(parts) >= 2 else banner

    # =========================================================================
    # EXTRACTION ET AFFICHAGE
    # =========================================================================

    def get_cvss_score(self, cve_data):
        """Extrait le score CVSS (v3.1 prioritaire, v3.0, v2 en fallback)."""
        if not cve_data:
            return 0.0
        metrics = cve_data.get('metrics', {})
        for version in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
            if metrics.get(version):
                return metrics[version][0]['cvssData'].get('baseScore', 0.0)
        return 0.0

    def get_summary(self, cve_data):
        """Extrait la description anglaise de la CVE."""
        if not cve_data:
            return "Pas de description."
        descriptions = cve_data.get('descriptions', [])
        return next((d['value'] for d in descriptions if d.get('lang') == 'en'),
                    descriptions[0]['value'] if descriptions else 'Pas de description.')

    def display_cve(self, cve_data):
        """Affiche une CVE avec code couleur selon la sévérité."""
        if not cve_data:
            return

        cve_id    = cve_data.get('id', 'N/A')
        published = cve_data.get('published', 'Inconnue')[:10]  # YYYY-MM-DD uniquement
        summary   = self.get_summary(cve_data)
        score     = self.get_cvss_score(cve_data)

        # Extraction du vecteur, sévérité et version CVSS
        metrics  = cve_data.get('metrics', {})
        severity = vector = version = 'N/A'
        for v, key in [('cvssMetricV31', 'v3.1'), ('cvssMetricV30', 'v3.0'), ('cvssMetricV2', 'v2')]:
            if metrics.get(v):
                m        = metrics[v][0]['cvssData']
                severity = m.get('baseSeverity', metrics[v][0].get('baseSeverity', 'N/A'))
                # v3 utilise 'attackVector', v2 utilise 'accessVector'
                vector   = m.get('attackVector') or m.get('accessVector', 'N/A')
                version  = key
                break

        # Extraction du CWE (type de faiblesse : ex CWE-79 = XSS, CWE-89 = SQLi)
        cwe_list = [
            desc['value']
            for w in cve_data.get('weaknesses', [])
            for desc in w.get('description', [])
            if desc.get('lang') == 'en'
        ]
        cwe_str = ', '.join(cwe_list) if cwe_list else 'N/A'

        # --- LOGIQUE DE COULEUR (Visualisation du risque) ---
        # 9.0 - 10.0 : CRITIQUE | 7.0 - 8.9 : ÉLEVÉE | < 7.0 : MOYENNE
        print("-" * 65)
        if score >= 9.0:
            self.style.notify_error(  f"CRITIQUE | {cve_id} | Score: {score}/10 ({version})")
        elif score >= 7.0:
            self.style.notify_warning(f"ÉLEVÉE   | {cve_id} | Score: {score}/10 ({version})")
        else:
            self.style.notify_success(f"MOYENNE  | {cve_id} | Score: {score}/10 ({version})")

        print(f"  Publiée le : {published}")
        print(f"  Sévérité   : {severity}")
        print(f"  Vecteur    : {vector}")  # NETWORK = exploitable à distance, LOCAL = accès requis
        print(f"  CWE        : {cwe_str}")
        print(f"\n  Description :\n  {summary[:300]}{'...' if len(summary) > 300 else ''}")
        print("-" * 65 + "\n")


# =============================================================================
# ZONE DE TEST
# =============================================================================
if __name__ == "__main__":
    try:
        searcher = CVESearcher(api_key=None)
        print("\n--- TEST : Moteur de Recherche CVE NVD v2 (Penops) ---")

        while True:
            print("1. Chercher par ID        (ex: CVE-2021-44228)")
            print("2. Chercher par produit   (ex: OpenSSH 6.6)")
            print("3. Quitter")
            choice = input("\nChoix > ").strip()

            if choice == '1':
                cve_id = input("ID CVE : ").strip()
                if cve_id:
                    result = searcher.search_by_id(cve_id)
                    if result:
                        searcher.display_cve(result)
            elif choice == '2':
                keyword = input("Produit/version : ").strip()
                if keyword:
                    results = searcher.search_by_keyword(keyword)
                    for item in results:
                        searcher.display_cve(item)
                    if not results:
                        searcher.style.notify_info("Aucune vulnérabilité trouvée.")
            elif choice == '3':
                break
            else:
                searcher.style.notify_warning("Choix invalide.")

    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")