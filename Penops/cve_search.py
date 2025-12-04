"""
Module: cve_search.py
Description: Moteur de recherche de vulnérabilités (CVE) connecté à l'API publique de CIRCL.
             Ce module agit comme un client HTTP spécialisé :
             1. Il interroge la base de données distante.
             2. Il récupère les failles au format JSON.
             3. Il filtre et met en forme les résultats pour l'affichage.
Auteur: MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys
import os
import json
import requests
from tool_style import ToolStyle
class CVESearcher:
    """
    Classe "Client API".
    Elle encapsule toute la complexité des requêtes réseau vers cve.circl.lu.
    """

    def __init__(self):
        self.style = ToolStyle()
        # L'URL de base de l'API (point d'entrée)
        self.base_url = "https://cve.circl.lu/api/"
        # On se présente poliment au serveur (User-Agent) pour éviter d'être bloqué
        self.headers = {"User-Agent": "Penops-Toolkit/1.0"}

    def search_by_id(self, cve_id):
        """
        Recherche chirurgicale : Trouve une faille précise par son identifiant.
        Exemple d'URL générée : https://cve.circl.lu/api/cve/CVE-2021-44228
        """
        self.style.notify_info(f"Recherche des détails pour {cve_id}...")
        
        try:
            # Construction dynamique de l'URL
            url = f"{self.base_url}cve/{cve_id}"
            
            # Envoi de la requête GET (timeout de 10s pour ne pas bloquer indéfiniment)
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json() # Conversion de la réponse brute en dictionnaire Python
                
                # Cas particulier de l'API CIRCL : Elle renvoie "null" (donc None en Python)
                # si l'ID n'existe pas, au lieu d'une erreur 404.
                if not data:
                    self.style.notify_warning(f"Aucune information trouvée pour {cve_id}.")
                    return None
                return data
            else:
                self.style.notify_error(f"Erreur API : Le serveur a répondu {response.status_code}")
                return None
                
        except requests.RequestException as e:
            # Gestion des pannes réseau (DNS, coupure internet, etc.)
            self.style.notify_error(f"Erreur de connexion : {e}")
            return None

    def search_by_product(self, keyword):
        """
        Recherche large : Trouve toutes les failles contenant un mot-clé.
        Utilisé par le scanner automatique pour vérifier les services (ex: 'apache 2.4').
        """
        self.style.notify_info(f"Recherche de vulnérabilités pour : '{keyword}'...")
        
        try:
            url = f"{self.base_url}search/{keyword}"
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                # LIMITATION : On ne garde que les 10 premiers résultats.
                # Une recherche comme "Windows" pourrait renvoyer des milliers de lignes,
                # ce qui rendrait le terminal illisible.
                return data[:10] if data else []
            else:
                self.style.notify_error(f"Erreur API : {response.status_code}")
                return []
                
        except requests.RequestException as e:
            self.style.notify_error(f"Erreur de connexion : {e}")
            return []

    def display_cve(self, cve_data):
        """
        Affiche les données brutes JSON sous une forme lisible pour l'humain.
        Gère le code couleur en fonction du score CVSS (Common Vulnerability Scoring System).
        """
        if not cve_data:
            return

        # Extraction sécurisée des données (avec valeurs par défaut si manquantes)
        cve_id = cve_data.get('id', 'N/A')
        summary = cve_data.get('summary', 'Pas de description disponible.')
        published = cve_data.get('Published', 'Inconnue')
        
        # Récupération et conversion du score (c'est parfois une chaine de caractères)
        cvss = cve_data.get('cvss')
        try:
            score = float(cvss) if cvss else 0.0
        except ValueError:
            score = 0.0

        print("-" * 60)
        
        # --- LOGIQUE DE COULEUR (Visualisation du risque) ---
        # 9.0 - 10.0 : CRITIQUE (Rouge) -> Danger immédiat
        # 7.0 - 8.9  : ÉLEVÉE (Jaune/Orange)
        # 0.0 - 6.9  : MOYENNE/FAIBLE (Vert/Bleu)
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