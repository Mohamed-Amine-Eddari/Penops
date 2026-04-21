"""
Module: web_vuln_scanner.py
Description: Scanner web unifié regroupant XSS, SQLi et SSTI.
"""

from tool_style import ToolStyle
from xss_scanner import XSSScanner
from sqli_scanner import SQLiScanner
from ssti_scanner import SSTIScanner

class WebVulnScanner:
    """Orchestrateur pour les scans de vulnérabilités Web (XSS, SQLi, SSTI)."""

    def __init__(self):
        self.style = ToolStyle()
        self.xss = XSSScanner()
        self.sqli = SQLiScanner()
        self.ssti = SSTIScanner()

    def scan(self, url: str) -> dict:
        """Exécute tous les scanners web sur l'URL cible."""
        self.style.notify_info(f"Lancement du SCAN WEB UNIFIÉ sur : {url}")
        print("="*60)
        
        results = {
            "target": url,
            "xss": None,
            "sqli": None,
            "ssti": None,
            "total_vulns": 0
        }

        # 1. Scan XSS
        xss_res = self.xss.scan(url)
        results["xss"] = xss_res
        results["total_vulns"] += xss_res.get("vulnerabilities_found", 0)
        print("-" * 40)

        # 2. Scan SQLi
        sqli_res = self.sqli.scan(url)
        results["sqli"] = sqli_res
        results["total_vulns"] += sqli_res.get("vulnerabilities", 0)
        print("-" * 40)

        # 3. Scan SSTI
        ssti_res = self.ssti.scan(url)
        results["ssti"] = ssti_res
        results["total_vulns"] += ssti_res.get("vulnerabilities", 0)
        
        print("="*60)
        if results["total_vulns"] == 0:
            self.style.notify_success(f"Scan web terminé : Aucune vulnérabilité critique détectée sur {url}")
        else:
            self.style.notify_warning(f"Scan web terminé : {results['total_vulns']} vulnérabilité(s) détectée(s) au total.")
        
        return results

if __name__ == "__main__":
    scanner = WebVulnScanner()
    target = input("URL à scanner > ").strip()
    if target:
        if not target.startswith("http"): target = "http://" + target
        scanner.scan(target)
