"""
Fichier: main.py
Description: Point d'entrée principal (CLI - Command Line Interface) du framework Penops.
             Ce fichier agit comme un "Menu Principal" : il ne fait pas les scans lui-même,
             mais il appelle les modules spécialisés (scanners, crackers, etc.) selon le choix de l'utilisateur.
Auteur:  MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys      # Interaction avec l'interpréteur (chemins, sortie du programme)
import os       # Interaction avec le système (nettoyage d'écran 'cls'/'clear')
import time     # Gestion du temps (pauses pour la lisibilité)

# =============================================================================
# 1. GESTION ROBUSTE DES CHEMINS (CRITIQUE)
# =============================================================================
# Pourquoi ce bloc ?
# Si vous lancez le script depuis un autre dossier (ex: /usr/bin/penops -> /opt/penops/main.py),
# Python ne trouve pas forcément les autres fichiers .py qui sont à côté de main.py.
# Ce code force Python à regarder dans le dossier où se trouve ce fichier précis.
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.append(current_dir)

print("[*] Initialisation du framework Penops...")

from tool_style import ToolStyle          # Gestion du design (couleurs, bannières)
from network_scanner import NetworkScanner # Outil 1 : Scan ARP
from port_scanner import PortScanner      # Outil 2 : Scan TCP
from shodan_scan import ShodanScanner     # Outil 3 : OSINT Shodan
from passpwnd import BreachChecker        # Outil 4 : Check mot de passe
from url_enum import UrlEnum              # Outil 5 : Dirbuster
from cve_search import CVESearcher        # Outil 6 : Recherche CVE
from cve_scan import VulnScanner          # Outil 7 : Scan complet (Port + CVE)
from hashcracker import HashCracker       # Outil 8 : Brute-force Hash


# =============================================================================
# 3. CLASSE D'INTERFACE (Le Cerveau du Menu)
# =============================================================================
class PenopsShell:
    """
    Cette classe gère toute l'interaction avec l'utilisateur :
    - Afficher le menu
    - Lire le choix (1, 2, 3...)
    - Lancer la bonne fonction
    """
    
    def __init__(self):
        # On charge le style dès le démarrage pour avoir les couleurs
        self.style = ToolStyle()

    def clear_screen(self):
        """Nettoie le terminal. Compatible Windows ('cls') et Linux/Mac ('clear')."""
        os.system('cls' if os.name == 'nt' else 'clear')

    def pause(self):
        """Petite fonction utilitaire pour empêcher le menu de réapparaître trop vite."""
        print("")
        input("Appuyez sur ENTRÉE pour revenir au menu...")

    # --- ACTIONS SPÉCIFIQUES (Chaque fonction gère un outil) ---

    def menu_network_scan(self):
        """Logique pour l'option 1 : Scan Réseau"""
        print("\n--- [1] SCAN RÉSEAU (ARP Discovery) ---")
        # .strip() enlève les espaces accidentels avant ou après l'entrée
        target = input("Entrez la plage IP (ex: 192.168.1.1/24) > ").strip()
        
        if target:
            try:
                # 1. Instanciation de l'outil
                scanner = NetworkScanner()
                # 2. Exécution du travail
                results = scanner.scan(target)
                # 3. Affichage du résultat
                scanner.display_results(results)
            except Exception as e:
                print(f"Erreur durant le scan : {e}")
        self.pause() # On attend avant de revenir au menu

    def menu_port_scan(self):
        """Logique pour l'option 2 : Scan de Ports"""
        print("\n--- [2] SCAN DE PORTS ---")
        target = input("Entrez l'IP cible ou l'adresse URL > ").strip()
        if target:
            scanner = PortScanner()
            print("[*] Scan des ports 1 à 1024 en cours... (Patientez)")
            # On scanne les ports 1 à 1024 (range s'arrête un cran avant la fin)
            results = scanner.scan(target, range(1, 1025))
            scanner.display_results(results)
        self.pause()

    def menu_shodan(self):
        """Logique pour l'option 3 : Shodan"""
        print("\n--- [3] OSINT SHODAN ---")
        scanner = ShodanScanner()
        
        # On ne lance le scan que si l'authentification (clé API) réussit
        if scanner.authenticate():
            target = input("Entrez l'IP cible > ").strip()
            if target:
                scanner.scan_ip(target)
        self.pause()

    def menu_pass_check(self):
        """Logique pour l'option 4 : Have I Been Pwned"""
        print("\n--- [4] CHECKER DE MOT DE PASSE (Data Breach) ---")
        pwd = input("Entrez le mot de passe à tester : ").strip()
        if pwd:
            checker = BreachChecker()
            # Renvoie le nombre de fois que le mdp a été vu dans des fuites
            count = checker.check_password(pwd)
            checker.display_results(pwd, count)
        self.pause()

    def menu_url_enum(self):
        """Logique pour l'option 5 : Énumération Web"""
        print("\n--- [5] ÉNUMÉRATION WEB (DirBuster) ---")
        url = input("Entrez l'URL cible (ex: http://site.com) > ").strip()
        if url:
            # Correction automatique : si l'utilisateur oublie http://, on l'ajoute
            if not url.startswith("http"): url = "http://" + url
            
            # Gestion de la wordlist optionnelle
            wlist = input("Chemin Wordlist (Appuyez sur Entrée pour utiliser la liste par défaut) > ").strip()
            wlist = wlist if wlist else None # Si vide, devient None
            
            scanner = UrlEnum()
            results = scanner.scan(url, wlist)
            scanner.display_results(results)
        self.pause()

    def menu_cve_search(self):
        """Logique pour l'option 6 : Recherche CVE"""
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
                # On affiche tous les résultats trouvés
                for item in res:
                    searcher.display_cve(item)
        self.pause()

    def menu_vuln_scan(self):
        """Logique pour l'option 7 : Scan Vulnérabilité Complet"""
        print("\n--- [7] SCANNER DE VULNÉRABILITÉS COMPLET ---")
        target = input("Entrez l'IP cible > ").strip()
        if target:
            # VulnScanner combine PortScanner et CVESearcher automatiquement
            scanner = VulnScanner()
            report = scanner.analyze_target(target)
            scanner.display_report(report)
        self.pause()

    def menu_hash_crack(self):
        """Logique pour l'option 8 : Cracking de Hash"""
        print("\n--- [8] CRACKER DE HASH (Dictionnaire) ---")
        target_hash = input("Hash à casser > ").strip()
        if target_hash:
            wlist = input("Chemin Wordlist > ").strip()
            if wlist:
                cracker = HashCracker()
                cracker.crack(target_hash, wlist)
            else:
                print("[-] Erreur : Une wordlist est obligatoire pour cette attaque.")
        self.pause()

    def run(self):
        """
        BOUCLE PRINCIPALE DU PROGRAMME (Game Loop).
        C'est ici que tout se passe. Le programme tourne indéfiniment
        jusqu'à ce que l'utilisateur choisisse "99".
        """
        while True:
            # 1. On nettoie l'écran à chaque retour au menu pour garder ça propre
            self.clear_screen()
            
            # 2. On affiche le logo stylé
            self.style.print_banner()
            
            # 3. On affiche les options
            print("  [1]  Scan Réseau (ARP Discovery)")
            print("  [2]  Scan de Ports (TCP Connect)")
            print("  [3]  OSINT - Shodan Scan")
            print("  [4]  OSINT - Password Breach Check")
            print("  [5]  WEB   - URL Enum / DirBuster")
            print("  [6]  VULN  - Recherche CVE (Base de données)")
            print("  [7]  VULN  - Scan Automatique (Ports + CVE)")
            print("  [8]  CRACK - Hash Cracker (Dictionnaire)")
            print("  [0] Quitter")
            print("-" * 50)
            
            try:
                # 4. On attend le choix de l'utilisateur
                choice = input(" Penops > ").strip()
                
                # 5. Aiguillage vers la bonne fonction
                if choice == '1': self.menu_network_scan()
                elif choice == '2': self.menu_port_scan()
                elif choice == '3': self.menu_shodan()
                elif choice == '4': self.menu_pass_check()
                elif choice == '5': self.menu_url_enum()
                elif choice == '6': self.menu_cve_search()
                elif choice == '7': self.menu_vuln_scan()
                elif choice == '8': self.menu_hash_crack()
                elif choice == '0':
                    print("\n[*] Fermeture de Penops. À bientôt !")
                    break # Sort de la boucle While, ce qui termine le script
                else:
                    print("\n[!] Choix invalide, réessayez.")
                    time.sleep(1)
            
            except KeyboardInterrupt:
                # Gestion du CTRL+C pour ne pas planter salement
                print("\n[!] Retour au menu...")
                time.sleep(1)

# =============================================================================
# 4. POINT D'ENTRÉE (Execution)
# =============================================================================
# Cette condition vérifie si le fichier est lancé directement (python main.py)
# ou s'il est importé par un autre script (ce qui ne devrait pas arriver ici).
if __name__ == "__main__":
    app = PenopsShell() # Création de l'application
    app.run()           # Lancement de la boucle principale