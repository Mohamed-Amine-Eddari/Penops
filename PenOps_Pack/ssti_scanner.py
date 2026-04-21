"""
Module: ssti_scanner.py
Description: Scanner de vulnérabilités Server-Side Template Injection (SSTI) avancé.
"""

import requests
import urllib3
import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin
from bs4 import BeautifulSoup
from typing import Dict, Optional, List

# Importation du gestionnaire de style
from tool_style import ToolStyle

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class SSTIScanner:
    """Détection SSTI via évaluation d'expressions et analyse des formulaires."""

    DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"

    # Dictionnaire étendu des payloads (1337 * 2 = 2674)
    PAYLOADS: Dict[str, str] = {
        "Jinja2 / Twig / Nunjucks (Standard)": "{{1337*2}}",
        "Jinja2 / Twig (Spaces)": "{{ 1337 * 2 }}",
        "FreeMarker / Velocity / Mako / Miva": "${1337*2}",
        "FreeMarker / Mako (Spaces)": "${ 1337 * 2 }",
        "Smarty": "{1337*2}",
        "Smarty (Spaces)": "{ 1337 * 2 }",
        "Thymeleaf (Standard)": "[[${1337*2}]]",
        "Thymeleaf (Inline)": "[(1337*2)]",
        "Thymeleaf (Spring EL)": "*{1337*2}",
        "ERB / Tornado / ASP / EJS": "<%= 1337*2 %>",
        "EJS (Stripped)": "<%- 1337*2 %>",
        "AngularJS / VueJS": "[[1337*2]]",
        "Slim / Jade / Pug": "#{1337*2}",
        "Dot / DoT.js": "{{=1337*2}}",
        "Handlebars / Mustache": "{{{1337*2}}}",
        "Velocity (Formal)": "$!{1337*2}",
        "Miva": "<MvEVAL EXPR=\"{1337*2}\">",
        "Pug": "= 1337*2",
        "Razor (ASP.NET)": "@(1337*2)",
        "Expression Language (JSP)": "${1337*2}",
        "Liquid": "{{ 1337 | times: 2 }}", # Cas particulier pour Liquid
    }

    EXPECTED_RESULT = "2674"

    def __init__(self, timeout: float = 10.0) -> None:
        self.style = ToolStyle()
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.DEFAULT_UA})
        self.session.verify = False
        self.vulns_found = 0

    def _request(self, method: str, url: str, data: Dict = None, params: Dict = None) -> Optional[requests.Response]:
        """Méthode interne pour centraliser les requêtes HTTP."""
        try:
            if method.upper() == "POST":
                return self.session.post(url, data=data, timeout=self.timeout)
            return self.session.get(url, params=params, timeout=self.timeout)
        except Exception as e:
            self.style.notify_debug(f"Erreur SSTI ({method}) sur {url}: {e}")
            return None

    def _is_vulnerable(self, response: requests.Response, payload: str) -> bool:
        """Vérifie si le payload a été évalué sans être simplement reflété (Anti-False Positive)."""
        if not response:
            return False
        
        content = response.text
        # Cas particulier pour le payload Liquid qui contient 'times: 2'
        check_payload = payload
        if "times: 2" in payload:
            check_payload = "1337 | times: 2"

        # Le SSTI est confirmé si le résultat (2674) est là MAIS le payload ne l'est pas
        if self.EXPECTED_RESULT in content and check_payload not in content:
            return True
        return False

    def test_url_params(self, url: str):
        """Teste l'injection SSTI dans chaque paramètre GET de l'URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return

        self.style.notify_info(f"Analyse des paramètres GET : {list(params.keys())}")
        for param_name in params:
            for engine, payload in self.PAYLOADS.items():
                test_params = {k: v[0] for k, v in params.items()}
                test_params[param_name] = payload
                
                resp = self._request("GET", url, params=test_params)
                if self._is_vulnerable(resp, payload):
                    self.style.notify_error(f"SSTI DÉTECTÉE - Moteur probable : {engine}")
                    print(f"    URL       : {url}")
                    print(f"    Paramètre : {param_name}")
                    print(f"    Payload   : {payload}")
                    self.vulns_found += 1
                    break # On passe au paramètre suivant si trouvé

    def scan_forms(self, url: str):
        """Détecte les formulaires et injecte les payloads SSTI."""
        resp = self._request("GET", url)
        if not resp:
            return
        
        soup = BeautifulSoup(resp.text, 'html.parser')
        forms = soup.find_all('form')
        
        if not forms:
            return

        self.style.notify_info(f"Analyse de {len(forms)} formulaire(s) pour SSTI")
        for i, form in enumerate(forms, 1):
            action = form.get('action') or "" # Gestion action vide (soumission à la même page)
            method = form.get('method', 'get').lower()
            target_url = urljoin(url, action)
            
            # Recherche exhaustive des champs saisissables
            fields = []
            base_data = {}
            for tag in form.find_all(['input', 'textarea', 'select', 'button']):
                name = tag.get('name')
                if not name:
                    continue
                
                # On ignore les boutons sans valeur sauf s'ils servent à la soumission
                tag_type = tag.get('type', '').lower()
                if tag.name == 'button' and tag_type != 'submit':
                    continue
                
                fields.append(name)
                # Valeur par défaut : on garde la valeur existante ou on met 'test'
                base_data[name] = tag.get('value') or 'test'

            if not fields:
                continue

            self.style.notify_info(f"   Formulaire #{i} ({method.upper()}) -> {target_url}")
            for p in fields:
                for engine, payload in self.PAYLOADS.items():
                    data = base_data.copy()
                    data[p] = payload
                    
                    # Envoi de la requête selon la méthode du formulaire
                    resp = self._request(
                        method, 
                        target_url, 
                        data=data if method == "post" else None, 
                        params=data if method == "get" else None
                    )
                    
                    if self._is_vulnerable(resp, payload):
                        self.style.notify_error(f"SSTI DÉTECTÉE (Formulaire #{i}) - Moteur : {engine}")
                        print(f"    URL Cible : {target_url}")
                        print(f"    Champ     : {p}")
                        print(f"    Payload   : {payload}")
                        self.vulns_found += 1
                        break

    def scan(self, url: str) -> dict:
        """Point d'entrée principal du scanner SSTI."""
        self.style.notify_info(f"Lancement du scan SSTI sur : {url}")
        self.vulns_found = 0
        
        self.test_url_params(url)
        self.scan_forms(url)

        print()
        if self.vulns_found == 0:
            self.style.notify_success("Aucune vulnérabilité SSTI évidente détectée.")
        else:
            self.style.notify_warning(f"Scan terminé : {self.vulns_found} vulnérabilité(s) trouvée(s).")

        return {
            "url": url,
            "vulnerabilities": self.vulns_found,
            "status": "VULNERABLE" if self.vulns_found > 0 else "CLEAN"
        }

if __name__ == "__main__":
    scanner = SSTIScanner()
    target = input("URL à tester > ").strip()
    if target:
        if not target.startswith("http"):
            target = "http://" + target
        scanner.scan(target)
