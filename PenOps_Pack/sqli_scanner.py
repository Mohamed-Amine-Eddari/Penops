"""
Module  : sqli_scanner.py
Description : Scanner de vulnérabilités SQL Injection.

Trois techniques de détection, dans l'ordre de fiabilité décroissante :

  1. Error-Based    — injecte des caractères de rupture de syntaxe SQL et
                      détecte les messages d'erreur DBMS dans la réponse.
                      Technique la plus fiable car le DBMS révèle son erreur.

  2. Boolean-Based  — envoie deux requêtes (condition vraie, condition fausse)
                      et compare la longueur des réponses. Une différence
                      significative indique que le paramètre est injectable.
                      Technique aveugle : aucun message d'erreur visible.

  3. Time-Based     — injecte une fonction de délai (SLEEP, WAITFOR DELAY…)
                      et mesure le temps de réponse. Si la réponse prend ≥ 4.5s
                      alors que le délai demandé est 5s, l'injection est confirmée.
                      Technique last-resort quand les deux premières échouent.

Chaque finding est enregistré dans self.details pour alimenter le rapport PDF.
scan() remet les compteurs à zéro à chaque appel pour permettre la réutilisation
de l'objet sur plusieurs cibles dans la même session.
"""

import requests
import urllib3
import time
from urllib.parse import urlparse, parse_qs, urljoin
from bs4 import BeautifulSoup
from typing import List, Optional, Dict

from tool_style import ToolStyle

# Désactive les warnings SSL (certificats auto-signés courants sur les labos)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class SQLiScanner:
    """
    Détecte les injections SQL sur les paramètres GET et les formulaires POST.

    Flux d'exécution :
        scan(url)
          ├── scan_url_params()   → teste chaque param GET
          └── scan_forms()        → découvre les formulaires HTML, teste chaque champ

    Pour chaque paramètre/champ :
        test_error_based()   → si trouvé → return True  (stoppe les autres tests)
        test_boolean_based() → si trouvé → return True
        test_time_based()    → dernier recours
    """

    # ── User-Agent pour se faire passer pour un navigateur standard ──────────
    DEFAULT_UA = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/91.0.4472.124 Safari/537.36"
    )

    # ── Payloads Error-Based ─────────────────────────────────────────────────
    # Ces caractères brisent la syntaxe SQL si la valeur est insérée sans
    # échappement dans une requête. Ex : SELECT * WHERE id='<valeur>'
    # → SELECT * WHERE id=''' provoque une erreur de syntaxe MySQL.
    ERROR_PAYLOADS = ["'", "\"", "')", "\")", "`;", "\\"]

    # ── Paires Boolean-Based (vrai / faux) ───────────────────────────────────
    # Chaque tuple = (payload_vrai, payload_faux).
    # La condition VRAIE doit produire la réponse normale,
    # la condition FAUSSE doit produire une réponse différente (vide ou tronquée).
    BOOLEAN_PAIRS = [
        ("' AND 1=1--",  "' AND 1=2--"),   # guillemet simple, commentaire SQL
        ("\" AND 1=1--", "\" AND 1=2--"),   # guillemet double
        ("' OR '1'='1",  "' OR '1'='2"),    # OR classique
    ]

    # ── Payloads Time-Based par DBMS ─────────────────────────────────────────
    # Chaque entrée est associée au nom du DBMS pour affichage dans les findings.
    # Le délai demandé est 5 secondes ; on valide si la réponse prend ≥ 4.5s.
    TIME_PAYLOADS = {
        "MySQL":        "SLEEP(5)",
        "PostgreSQL":   "pg_sleep(5)",
        "MS SQL Server":"WAITFOR DELAY '0:0:5'",
        "Oracle":       "dbms_pipe.receive_message(('a'),5)",
        "Generic":      "'; WAITFOR DELAY '0:0:5'--",
    }

    # ── Signatures d'erreurs DBMS ────────────────────────────────────────────
    # Chaque DBMS produit des messages d'erreur distincts en cas de syntaxe SQL
    # invalide. Ces chaînes sont recherchées (lowercase) dans le corps de la réponse.
    DBMS_ERRORS = {
        "MySQL": [
            "you have an error in your sql syntax",
            "warning: mysql",
            "mysql_fetch_array()",
        ],
        "PostgreSQL": [
            "pg_query()",
            "syntax error at or near",
            "unterminated quoted string",
        ],
        "Microsoft SQL Server": [
            "unclosed quotation mark after the character string",
            "odbc sql server driver",
        ],
        "Oracle": ["ora-01756", "ora-00933"],
        "SQLite": ["sqlite3.operationalerror:", "sqlite_error"],
    }

    # ─────────────────────────────────────────────────────────────────────────
    def __init__(self, timeout: float = 10.0) -> None:
        self.style   = ToolStyle()
        self.timeout = timeout

        # Session HTTP persistante : réutilise les connexions TCP (plus rapide)
        # et propage les cookies entre les requêtes (utile pour les formulaires
        # qui nécessitent un état de session).
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.DEFAULT_UA})
        self.session.verify = False  # Ignore les erreurs de certificat SSL

        # Compteur et liste des findings — réinitialisés au début de chaque scan()
        self.vulns_found: int        = 0
        self.details:     List[Dict] = []

    # ── Couche transport ─────────────────────────────────────────────────────
    def _request(
        self,
        method: str,
        url:    str,
        data:   Dict = None,
        params: Dict = None,
    ) -> Optional[requests.Response]:
        """
        Envoie une requête HTTP GET ou POST.
        Capture toutes les exceptions réseau pour ne pas interrompre le scan
        si un seul paramètre provoque un timeout ou une erreur de connexion.
        """
        try:
            if method.upper() == "POST":
                return self.session.post(url, data=data, timeout=self.timeout)
            return self.session.get(url, params=params, timeout=self.timeout)
        except Exception as e:
            # On loggue en debug sans bloquer le scan sur les autres paramètres
            self.style.notify_debug(f"Requête {method} échouée sur {url}: {e}")
            return None

    # ── Détection d'erreur DBMS ───────────────────────────────────────────────
    def _detect_error(self, text: str) -> Optional[str]:
        """
        Compare le corps de la réponse (en minuscules) contre les signatures
        d'erreurs connues de chaque DBMS.
        Retourne le nom du DBMS si une signature est trouvée, None sinon.
        """
        text_lower = text.lower()
        for dbms, signatures in self.DBMS_ERRORS.items():
            for sig in signatures:
                if sig in text_lower:
                    return dbms
        return None

    # ── Technique 1 : Error-Based ─────────────────────────────────────────────
    def test_error_based(
        self,
        url:           str,
        param_name:    str,
        current_value: str,
        method:        str  = "GET",
        base_data:     Dict = None,
    ) -> bool:
        """
        Pour chaque payload, concatène le payload à la valeur actuelle du paramètre
        et envoie la requête. Si le DBMS répond avec un message d'erreur SQL,
        l'injection est confirmée.

        Exemple : si current_value = "1" et payload = "'",
        la requête enverra param=1' qui cassera la requête SQL côté serveur.
        """
        for payload in self.ERROR_PAYLOADS:
            # On ajoute le payload à la fin de la valeur existante (ne pas remplacer)
            # pour préserver le contexte de la requête SQL originale.
            injected = f"{current_value}{payload}"

            if method == "GET":
                resp = self._request("GET", url, params={param_name: injected})
            else:
                # Pour POST : copier les données du formulaire et remplacer
                # uniquement le champ testé — les autres champs conservent
                # leurs valeurs d'origine pour que le formulaire reste valide.
                data = base_data.copy()
                data[param_name] = injected
                resp = self._request("POST", url, data=data)

            if resp and (dbms := self._detect_error(resp.text)):
                self.style.notify_error(
                    f"SQLi Error-based ({dbms}) sur '{param_name}' avec '{payload}'"
                )
                # Enregistrer le finding avec tous les détails pour le rapport PDF
                self.details.append({
                    "param":   param_name,
                    "type":    f"error-based ({dbms})",
                    "payload": payload,
                    "method":  method,
                    "url":     url,
                })
                return True  # Un seul finding par paramètre suffit

        return False

    # ── Technique 2 : Boolean-Based ───────────────────────────────────────────
    def test_boolean_based(
        self,
        url:           str,
        param_name:    str,
        current_value: str,
        method:        str  = "GET",
        base_data:     Dict = None,
    ) -> bool:
        """
        Envoie deux requêtes par paire (condition vraie, condition fausse).
        Si les réponses ont des longueurs différentes, le paramètre réagit à
        la logique SQL → signe d'une injection aveugle.

        Limite : les différences de longueur peuvent venir de contenu dynamique
        (publicités, timestamps). Ce test peut produire des faux positifs sur
        des pages très dynamiques.
        """
        for true_payload, false_payload in self.BOOLEAN_PAIRS:

            # ── Requête "vraie" : la condition SQL doit retourner les données normales
            val_true = f"{current_value}{true_payload}"
            if method == "GET":
                resp_true = self._request("GET", url, params={param_name: val_true})
            else:
                d = base_data.copy()
                d[param_name] = val_true
                resp_true = self._request("POST", url, data=d)

            if not resp_true:
                continue  # Erreur réseau, essayer la prochaine paire

            # ── Requête "fausse" : la condition SQL doit retourner une réponse vide/différente
            val_false = f"{current_value}{false_payload}"
            if method == "GET":
                resp_false = self._request("GET", url, params={param_name: val_false})
            else:
                d = base_data.copy()
                d[param_name] = val_false
                resp_false = self._request("POST", url, data=d)

            if not resp_false:
                continue

            # Comparaison par longueur : simple mais efficace pour une détection rapide.
            # Une différence de 1 char peut être un faux positif (ex: CSRF token dans la page).
            # TODO: améliorer avec une comparaison de similarité (difflib.SequenceMatcher).
            if len(resp_true.text) != len(resp_false.text):
                self.style.notify_error(
                    f"SQLi Boolean-based suspectée sur '{param_name}'"
                )
                self.details.append({
                    "param":   param_name,
                    "type":    "boolean-based",
                    "payload": true_payload,
                    "method":  method,
                    "url":     url,
                })
                return True

        return False

    # ── Technique 3 : Time-Based ──────────────────────────────────────────────
    def test_time_based(
        self,
        url:           str,
        param_name:    str,
        current_value: str,
        method:        str  = "GET",
        base_data:     Dict = None,
    ) -> bool:
        """
        Injecte une fonction de délai SQL et mesure le temps de réponse.
        La structure du payload est : <valeur>' AND <SLEEP_FUNC>--
        Le guillemet simple ferme la chaîne SQL, AND enchaîne la fonction
        de délai, -- commente le reste de la requête originale.

        Seuil de détection : 4.5s (légèrement en-dessous des 5s demandés
        pour absorber la latence réseau et la variabilité CPU du serveur).
        """
        for dbms, sleep_func in self.TIME_PAYLOADS.items():
            # Construction du payload complet :
            # valeur_originale' AND SLEEP(5)--
            full_payload = f"{current_value}' AND {sleep_func}--"

            start = time.time()

            if method == "GET":
                resp = self._request("GET", url, params={param_name: full_payload})
            else:
                data = base_data.copy()
                data[param_name] = full_payload
                resp = self._request("POST", url, data=data)

            duration = time.time() - start

            # Seuil de 4.5s : on demande 5s mais on accepte un peu moins
            # pour absorber la latence réseau variable.
            if duration >= 4.5:
                self.style.notify_error(
                    f"SQLi Time-based ({dbms}) sur '{param_name}' "
                    f"(délai mesuré : {duration:.1f}s)"
                )
                self.details.append({
                    "param":   param_name,
                    "type":    f"time-based ({dbms})",
                    "payload": full_payload,
                    "method":  method,
                    "url":     url,
                })
                return True

        return False

    # ── Scan des paramètres GET ───────────────────────────────────────────────
    def scan_url_params(self, url: str) -> None:
        """
        Extrait les paramètres de la query string et teste chaque paramètre
        avec les trois techniques dans l'ordre (error → boolean → time).
        S'arrête dès qu'une technique confirme l'injection sur un paramètre.
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)  # {nom: [valeur1, ...], ...}

        if not params:
            return  # Pas de paramètres GET dans l'URL

        self.style.notify_info(f"Paramètres GET testés : {list(params.keys())}")

        for param_name in params:
            # parse_qs retourne une liste de valeurs, on prend la première
            current_value = params[param_name][0]

            # Ordre d'essai : error-based en premier (le plus précis),
            # puis boolean (aveugle mais fiable), puis time-based (lent).
            if (
                self.test_error_based(url, param_name, current_value)
                or self.test_boolean_based(url, param_name, current_value)
                or self.test_time_based(url, param_name, current_value)
            ):
                self.vulns_found += 1

    # ── Scan des formulaires HTML ─────────────────────────────────────────────
    def scan_forms(self, url: str) -> None:
        """
        1. Télécharge la page et parse le HTML avec BeautifulSoup.
        2. Pour chaque formulaire, extrait action + method + champs (input/textarea).
        3. Construit un dict de données avec les valeurs par défaut du formulaire.
        4. Teste chaque champ avec les trois techniques.

        L'URL d'action est résolue en URL absolue via urljoin pour gérer
        les actions relatives (/submit) et absolues (https://...).
        """
        resp = self._request("GET", url)
        if not resp:
            return

        soup  = BeautifulSoup(resp.text, "html.parser")
        forms = soup.find_all("form")

        if not forms:
            return

        self.style.notify_info(f"{len(forms)} formulaire(s) détecté(s)")

        for i, form in enumerate(forms):
            # Récupère l'URL de soumission du formulaire
            action     = form.get("action") or url
            method     = form.get("method", "get").lower()
            target_url = urljoin(url, action)

            # Construit le dict de données avec les valeurs par défaut
            # pour que le formulaire reste cohérent lors du test d'un champ.
            data   = {}
            fields = []
            for tag in form.find_all(["input", "textarea"]):
                name = tag.get("name")
                if name:
                    fields.append(name)
                    # Utilise la valeur par défaut du champ si elle existe,
                    # sinon "test" (valeur neutre acceptable pour la plupart des formulaires)
                    data[name] = tag.get("value", "test")

            self.style.notify_info(
                f"Form #{i+1} ({method.upper()}) → {target_url}  champs={fields}"
            )

            for field in fields:
                if (
                    self.test_error_based(target_url, field, data[field], method, data)
                    or self.test_boolean_based(target_url, field, data[field], method, data)
                    or self.test_time_based(target_url, field, data[field], method, data)
                ):
                    self.vulns_found += 1

    # ── Point d'entrée public ─────────────────────────────────────────────────
    def scan(self, url: str) -> dict:
        """
        Lance le scan complet : paramètres GET puis formulaires POST.

        Remet à zéro les compteurs avant chaque scan pour permettre la
        réutilisation de l'objet sur plusieurs URLs dans la même session.

        Retourne :
            {
                "url":             str,   # URL analysée
                "vulnerabilities": int,   # nombre de paramètres vulnérables
                "status":          str,   # "VULNERABLE" ou "SECURE"
                "details":         list,  # liste de findings détaillés
            }
        Les details sont consommés par WebVulnScanner → PenOpsReportBuilder
        pour les afficher dans la section SQLi du rapport PDF.
        """
        self.style.notify_info(f"Scan SQLi sur : {url}")

        # Remise à zéro pour permettre la réutilisation de l'objet
        self.vulns_found = 0
        self.details     = []

        self.scan_url_params(url)
        self.scan_forms(url)

        if self.vulns_found == 0:
            self.style.notify_success("Aucune faille SQLi détectée.")
        else:
            self.style.notify_warning(
                f"{self.vulns_found} paramètre(s) vulnérable(s) à l'injection SQL."
            )

        return {
            "url":             url,
            "vulnerabilities": self.vulns_found,
            "status":          "VULNERABLE" if self.vulns_found > 0 else "SECURE",
            "details":         self.details,  # détails par finding pour le rapport PDF
        }


# ── Mode autonome ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    scanner = SQLiScanner()
    target  = input("URL à scanner > ").strip()
    if target:
        if not target.startswith("http"):
            target = "http://" + target
        result = scanner.scan(target)
        print(f"\nRésultat : {result['status']}  ({result['vulnerabilities']} vuln(s))")
        for d in result["details"]:
            print(f"  [{d['type']}] param={d['param']}  payload={d['payload'][:60]}")
