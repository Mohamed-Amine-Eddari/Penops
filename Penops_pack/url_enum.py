# -*- coding: utf-8 -*-

"""
Module: url_enum.py
Description: Scanner de répertoires web (Directory Buster).
             Cherche des fichiers et dossiers cachés sur un site web.
             Fait partie du framework Penops.
Auteur: TonNom
Version: 1.0
"""

import sys
import os
import concurrent.futures

# --- GESTION DES DÉPENDANCES ---
try:
    import requests
except ImportError:
    print("\n[!] Erreur Critique : La librairie 'requests' est manquante.")
    print("[-] Veuillez l'installer avec : pip install requests")
    sys.exit(1)

# --- IMPORTATION UNIVERSELLE (Logique robuste) ---
try:
    current_folder = os.path.dirname(os.path.abspath(__file__))
    if current_folder not in sys.path:
        sys.path.append(current_folder)
    from tool_style import ToolStyle
except ImportError as e:
    print(f"\n[!] Erreur Critique : Impossible d'importer 'tool_style.py'")
    sys.exit(1)

class UrlEnum:
    """
    Classe responsable de l'énumération de répertoires web via force brute.
    """

    def __init__(self):
        self.style = ToolStyle()
        # Headers pour ressembler à un navigateur ou un outil pro
        self.headers = {
            "User-Agent": "Penops/1.0 (Educational Pentest Framework)"
        }

    def check_path(self, base_url, path):
        """
        Teste un chemin spécifique sur l'URL cible.
        Args:
            base_url (str): L'URL racine (ex: http://site.com)
            path (str): Le dossier à tester (ex: admin)
        Returns:
            tuple: (url_complete, status_code) si trouvé, sinon None.
        """
        # Construction propre de l'URL
        url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        
        try:
            # Requête GET (allow_redirects=True est souvent utile, mais on le laisse par défaut)
            response = requests.get(url, headers=self.headers, timeout=3)
            
            # Code 200 : Page trouvée et accessible
            if response.status_code == 200:
                return (url, 200)
            
            # Code 403 : Page existante mais accès interdit (souvent très intéressant)
            elif response.status_code == 403:
                return (url, 403)
            
            # Autres codes (404, 500, etc.) : On ignore pour ce scanner simple
            return None

        except requests.RequestException:
            # Erreur de connexion, DNS, timeout... On ignore silencieusement
            return None

    def scan(self, target_url, wordlist_path=None):
        """
        Lance le scan multi-threadé.
        Args:
            target_url (str): L'URL cible.
            wordlist_path (str): Chemin vers un fichier texte (optionnel).
        """
        # Liste par défaut si aucune wordlist n'est fournie (Mode Rapide)
        default_paths = [
            "admin", "login", "dashboard", "config", "backup", "uploads", "images",
            "assets", "includes", "api", "test", "administrator", "wp-admin",
            "robots.txt", "sitemap.xml", ".env", ".git", "server-status", "phpmyadmin"
        ]
        
        paths_to_test = []

        # Chargement de la liste
        if wordlist_path and os.path.exists(wordlist_path):
            self.style.notify_info(f"Chargement de la wordlist : {wordlist_path}")
            try:
                with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                    paths_to_test = [line.strip() for line in f if line.strip()]
            except Exception as e:
                self.style.notify_error(f"Erreur de lecture du fichier : {e}")
                return []
        else:
            self.style.notify_info("Aucune wordlist fournie. Utilisation de la liste par défaut (20 communs).")
            paths_to_test = default_paths

        self.style.notify_info(f"Démarrage du scan Web sur {target_url}...")
        self.style.notify_info(f"Chemins à tester : {len(paths_to_test)} (Mode Multi-thread)")
        
        found_urls = []
        
        # ThreadPoolExecutor pour la rapidité (20 threads simultanés)
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            # Soumission des tâches
            futures = {executor.submit(self.check_path, target_url, path): path for path in paths_to_test}
            
            # Traitement des résultats au fil de l'eau
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    url, status = result
                    found_urls.append(result)
                    
                    # Affichage immédiat
                    if status == 200:
                        print(f"   [+] Trouvé (200) : {url}")
                    elif status == 403:
                        print(f"   [!] Interdit (403): {url}")

        return found_urls

    def display_results(self, results):
        """
        Affiche le résumé final.
        """
        print("\n" + "="*50)
        print(" RÉSULTATS DU SCAN WEB")
        print("="*50)
        
        if not results:
            self.style.notify_warning("Aucun répertoire intéressant trouvé.")
        else:
            for url, status in results:
                if status == 200:
                    self.style.notify_success(f"(200 OK) {url}")
                elif status == 403:
                    self.style.notify_warning(f"(403 Forbidden) {url}")
        
        print("="*50 + "\n")

# --- Zone de Test ---
if __name__ == "__main__":
    try:
        scanner = UrlEnum()
        print("\n--- TEST : Web Directory Scanner (Penops) ---")
        
        # Demande de l'URL
        url_input = input("Entrez l'URL cible (ex: google.com) > ").strip()
        
        if url_input:
            # Ajout automatique de http:// si manquant
            if not url_input.startswith("http"):
                url_input = "http://" + url_input
                
            # Demande de wordlist (optionnel)
            wordlist_input = input("Chemin vers une wordlist (Entrée pour défaut) > ").strip()
            wordlist = wordlist_input if wordlist_input else None
            
            # Lancement
            found = scanner.scan(url_input, wordlist)
            scanner.display_results(found)
            
        else:
            scanner.style.notify_error("URL manquante.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")