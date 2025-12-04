
"""
Module: cve_search.py
Description: Moteur de recherche de vulnérabilités (CVE) utilisant l'API publique de CIRCL.
             Permet de trouver des failles par ID ou par nom de produit.
             Fait partie du framework Penops.
Auteur: Haitam El kazbari & Mohamed Amine Eddari 
"""

import sys
import os
import json

# --- GESTION DES DÉPENDANCES ---
try:
    import requests
except ImportError:
    print("\n[!] Erreur Critique : La librairie 'requests' est manquante.")
    print("[-] Veuillez l'installer avec : pip install requests")
    sys.exit(1)

# --- IMPORTATION UNIVERSELLE ---
try:
    current_folder = os.path.dirname(os.path.abspath(__file__))
    if current_folder not in sys.path:
        sys.path.append(current_folder)
    from tool_style import ToolStyle
except ImportError as e:
    print(f"\n[!] Erreur Critique : Impossible d'importer 'tool_style.py'")
    sys.exit(1)

class CVESearcher:
    """
    Classe responsable de l'interrogation de la base de données CVE (CIRCL).
    """

    def __init__(self):
        self.style = ToolStyle()
        self.base_url = "https://cve.circl.lu/api/"
        self.headers = {"User-Agent": "Penops-Toolkit/1.0"}

    def search_by_id(self, cve_id):
        """
        Recherche les détails d'une CVE spécifique par son ID.
        Args:
            cve_id (str): L'identifiant (ex: CVE-2021-44228).
        Returns:
            dict: Les détails de la CVE ou None si introuvable.
        """
        self.style.notify_info(f"Recherche des détails pour {cve_id}...")
        
        try:
            url = f"{self.base_url}cve/{cve_id}"
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                # Si l'API renvoie null (CVE inexistante), data sera None
                if not data:
                    self.style.notify_warning(f"Aucune information trouvée pour {cve_id}.")
                    return None
                return data
            else:
                self.style.notify_error(f"Erreur API : {response.status_code}")
                return None
                
        except requests.RequestException as e:
            self.style.notify_error(f"Erreur de connexion : {e}")
            return None

    def search_by_product(self, keyword):
        """
        Recherche des CVEs liées à un produit spécifique.
        Args:
            keyword (str): Le nom du produit (ex: apache 2.4).
        Returns:
            list: Une liste des 10 premières CVEs trouvées.
        """
        self.style.notify_info(f"Recherche de vulnérabilités pour : '{keyword}'...")
        
        try:
            url = f"{self.base_url}search/{keyword}"
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                # On limite aux 10 résultats les plus récents pour la lisibilité
                return data[:10] if data else []
            else:
                self.style.notify_error(f"Erreur API : {response.status_code}")
                return []
                
        except requests.RequestException as e:
            self.style.notify_error(f"Erreur de connexion : {e}")
            return []

    def display_cve(self, cve_data):
        """
        Affiche les détails d'une CVE avec un code couleur basé sur le score CVSS.
        """
        if not cve_data:
            return

        cve_id = cve_data.get('id', 'N/A')
        summary = cve_data.get('summary', 'Pas de description disponible.')
        published = cve_data.get('Published', 'Inconnue')
        
        # Gestion du score CVSS (parfois absent ou None)
        cvss = cve_data.get('cvss')
        try:
            score = float(cvss) if cvss else 0.0
        except ValueError:
            score = 0.0

        print("-" * 60)
        
        # Logique de couleur selon la gravité
        if score >= 9.0:
            self.style.notify_error(f"CRITIQUE | {cve_id} | Score: {score}/10")
        elif score >= 7.0:
            self.style.notify_warning(f"ÉLEVÉE   | {cve_id} | Score: {score}/10")
        else:
            self.style.notify_success(f"MOYENNE  | {cve_id} | Score: {score}/10")
            
        print(f"Publiée le : {published}")
        print(f"\nDescription :\n{summary}")
        print("-" * 60 + "\n")

# --- Zone de Test (Menu Interactif) ---
if __name__ == "__main__":
    try:
        searcher = CVESearcher()
        print("\n--- TEST : Moteur de Recherche CVE (Penops) ---")
        
        while True:
            print("\nQue voulez-vous faire ?")
            print("1. Chercher une CVE par son ID (ex: CVE-2021-44228)")
            print("2. Chercher des failles par Produit (ex: vsftpd 2.3.4)")
            print("3. Quitter")
            
            choice = input("\nVotre choix (1-3) > ").strip()
            
            if choice == '1':
                cve_input = input("Entrez l'ID CVE : ").strip()
                if cve_input:
                    result = searcher.search_by_id(cve_input)
                    if result:
                        searcher.display_cve(result)
                        
            elif choice == '2':
                prod_input = input("Entrez le nom du produit/version : ").strip()
                if prod_input:
                    results = searcher.search_by_product(prod_input)
                    if results:
                        searcher.style.notify_success(f"{len(results)} vulnérabilité(s) trouvée(s) (Top 10 affiché).")
                        for item in results:
                            searcher.display_cve(item)
                    else:
                        searcher.style.notify_info("Aucune vulnérabilité trouvée pour ce mot-clé.")
                        
            elif choice == '3':
                print("Au revoir !")
                break
            else:
                searcher.style.notify_warning("Choix invalide.")
                
    except KeyboardInterrupt:

        print("\n[!] Arrêt par l'utilisateur.")
