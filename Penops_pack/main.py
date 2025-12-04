
"""
Fichier: main.py
Description: Point d'entrée principal (CLI) du framework Penops.
             Version Corrigée : Fonctionne dans un dossier unique ("Flat layout").
Auteur: TonNom
Version: 3.1 (Fixed)
"""

import sys
import os
import time

# =============================================================================
# 1. GESTION DES IMPORTS (SIMPLIFIÉE)
# =============================================================================
# On ajoute le dossier courant au chemin système pour que Python trouve les fichiers.
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.append(current_dir)

print("[*] Initialisation du framework Penops...")

try:
    from tool_style import ToolStyle
    from network_scanner import NetworkScanner
    from port_scanner import PortScanner
    from shodan_scan import ShodanScanner
    from passpwnd import BreachChecker
    from url_enum import UrlEnum
    from cve_search import CVESearcher
    from cve_scan import VulnScanner
    from hashcracker import HashCracker

except ImportError as e:
    print(f"\n[!] ERREUR CRITIQUE : Un module manque à l'appel.")
    print(f"Détail : {e}")
    print("[*] Vérifiez que tous les fichiers .py sont dans le même dossier.")
    print("[*] Vérifiez les dépendances : pip install requests colorama shodan scapy")
    sys.exit(1)

# =============================================================================
# 2. INTERFACE UTILISATEUR (CLI)
# =============================================================================
class PenopsShell:
    def __init__(self):
        self.style = ToolStyle()

    def clear_screen(self):
        os.system('cls' if os.name == 'nt' else 'clear')

    def pause(self):
        print("")
        input("Appuyez sur ENTRÉE pour revenir au menu...")

    # --- ACTIONS DU MENU ---

    def menu_network_scan(self):
        print("\n--- [1] SCAN RÉSEAU (ARP) ---")
        target = input("Entrez la plage IP (ex: 192.168.1.1/24) > ").strip()
        if target:
            try:
                scanner = NetworkScanner()
                results = scanner.scan(target)
                scanner.display_results(results)
            except Exception as e:
                print(f"Erreur : {e}")
        self.pause()

    def menu_port_scan(self):
        print("\n--- [2] SCAN DE PORTS ---")
        target = input("Entrez l'IP cible ou l'adresse URL > ").strip()
        if target:
            scanner = PortScanner()
            print("[*] Scan des ports 1 à 1024 en cours...")
            results = scanner.scan(target, range(1, 1025))
            scanner.display_results(results)
        self.pause()

    def menu_shodan(self):
        print("\n--- [3] OSINT SHODAN ---")
        # Correction : ShodanScanner gère l'auth en interne ou via authenticate()
        scanner = ShodanScanner()
        if scanner.authenticate():
            target = input("Entrez l'IP cible > ").strip()
            if target:
                # Correction : La méthode s'appelle scan_ip, pas scan_host
                scanner.scan_ip(target)
        self.pause()

    def menu_pass_check(self):
        print("\n--- [4] CHECKER DE MOT DE PASSE (Data Breach) ---")
        pwd = input("Entrez le mot de passe à tester : ").strip()
        if pwd:
            checker = BreachChecker()
            count = checker.check_password(pwd)
            checker.display_results(pwd, count)
        self.pause()

    def menu_url_enum(self):
        print("\n--- [5] ÉNUMÉRATION WEB (DirBuster) ---")
        url = input("Entrez l'URL cible (ex: http://site.com) > ").strip()
        if url:
            if not url.startswith("http"): url = "http://" + url
            wlist = input("Chemin Wordlist (Entrée pour défaut) > ").strip()
            wlist = wlist if wlist else None
            
            scanner = UrlEnum()
            results = scanner.scan(url, wlist)
            scanner.display_results(results)
        self.pause()

    def menu_cve_search(self):
        print("\n--- [6] RECHERCHE CVE (Base de données) ---")
        print("1. Recherche par ID (ex: CVE-2021-44228)")
        print("2. Recherche par Produit (ex: Apache 2.4)")
        choice = input("Choix > ").strip()
        
        searcher = CVESearcher()
        
        if choice == '1':
            cve_id = input("ID CVE > ").strip()
            if cve_id:
                res = searcher.search_by_id(cve_id)
                searcher.display_cve(res)
        elif choice == '2':
            prod = input("Produit > ").strip()
            if prod:
                res = searcher.search_by_product(prod)
                for item in res:
                    searcher.display_cve(item)
        self.pause()

    def menu_vuln_scan(self):
        print("\n--- [7] SCANNER DE VULNÉRABILITÉS COMPLET ---")
        target = input("Entrez l'IP cible > ").strip()
        if target:
            scanner = VulnScanner()
            report = scanner.analyze_target(target)
            scanner.display_report(report)
        self.pause()

    def menu_hash_crack(self):
        print("\n--- [8] CRACKER DE HASH (Dictionnaire) ---")
        target_hash = input("Hash à casser > ").strip()
        if target_hash:
            wlist = input("Chemin Wordlist > ").strip()
            if wlist:
                cracker = HashCracker()
                cracker.crack(target_hash, wlist)
            else:
                print("[-] Wordlist obligatoire pour le brute-force.")
        self.pause()

    def run(self):
        while True:
            self.clear_screen()
            self.style.print_banner()
            
            print("  [1]  Scan Réseau (ARP Discovery)")
            print("  [2]  Scan de Ports (TCP Connect)")
            print("  [3]  OSINT - Shodan Scan")
            print("  [4]  OSINT - Password Breach Check")
            print("  [5]  WEB   - URL Enum / DirBuster")
            print("  [6]  VULN  - Recherche CVE (Base de données)")
            print("  [7]  VULN  - Scan Automatique (Ports + CVE)")
            print("  [8]  CRACK - Hash Cracker (Dictionnaire)")
            print("  [99] Quitter")
            print("-" * 50)
            
            try:
                choice = input(" Penops > ").strip()
                
                if choice == '1': self.menu_network_scan()
                elif choice == '2': self.menu_port_scan()
                elif choice == '3': self.menu_shodan()
                elif choice == '4': self.menu_pass_check()
                elif choice == '5': self.menu_url_enum()
                elif choice == '6': self.menu_cve_search()
                elif choice == '7': self.menu_vuln_scan()
                elif choice == '8': self.menu_hash_crack()
                elif choice == '99':
                    print("\n[*] Fermeture de Penops.")
                    break
                else:
                    print("\n[!] Choix invalide.")
                    time.sleep(1)
            except KeyboardInterrupt:
                print("\n[!] Retour au menu...")
                time.sleep(1)

if __name__ == "__main__":
    app = PenopsShell()
    app.run()