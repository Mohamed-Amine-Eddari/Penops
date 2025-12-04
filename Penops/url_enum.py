"""
Module: url_enum.py
Description: Scanner de répertoires web (Directory Buster).
             Cherche des fichiers et dossiers cachés sur un site web en testant une liste de noms communs.
             C'est une attaque par force brute (Brute-force) sur les URLs.
             
             Principe :
             1. On prend une URL de base (ex: http://site.com)
             2. On ajoute des noms de dossiers (ex: /admin, /login, /backup)
             3. On regarde le code de réponse HTTP (200 = Trouvé, 403 = Interdit, 404 = Inconnu)
             
Auteur:  MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys
import os
import concurrent.futures # Pour le Multi-threading (scanner plusieurs dossiers en même temps)
import requests # La librairie standard pour faire des requêtes HTTP en Python
from tool_style import ToolStyle

class UrlEnum:
    """
    Classe chargée de l'énumération Web.
    Elle agit comme un mini "DirBuster" ou "Gobuster".
    """

    def __init__(self):
        self.style = ToolStyle()
        # On définit un User-Agent personnalisé.
        # Pourquoi ? Certains pare-feux (WAF) bloquent les scripts Python par défaut (User-Agent: python-requests/x.x).
        # En mettant un nom "pro", on passe plus facilement inaperçu.
        self.headers = {
            "User-Agent": "Penops/1.0 (Educational Pentest Framework)"
        }

    def check_path(self, base_url, path):
        """
        [Unité de travail]
        Teste UN seul dossier sur le site cible.
        
        Args:
            base_url (str): Le site racine (ex: http://google.com)
            path (str): Le mot à tester (ex: admin)
            
        Returns:
            tuple: (url_complete, code_status) si le dossier existe, sinon None.
        """
        # Construction propre de l'URL pour éviter les doubles slashs (http://site.com//admin)
        # .rstrip('/') enlève le slash à la fin de l'URL de base
        # .lstrip('/') enlève le slash au début du chemin
        url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        
        try:
            # Envoi de la requête HTTP GET
            # timeout=3 : On attend max 3 secondes. Si le serveur rame, on passe au suivant.
            response = requests.get(url, headers=self.headers, timeout=3)
            
            # Analyse du Code HTTP (Status Code)
            
            # 200 OK : La page existe et on peut la voir. BINGO !
            if response.status_code == 200:
                return (url, 200)
            
            # 403 Forbidden : La page existe mais le serveur nous interdit l'entrée.
            # C'est souvent très intéressant (zone admin, fichiers de config...).
            elif response.status_code == 403:
                return (url, 403)
            
            # 404 Not Found (et autres erreurs 500, etc.) : On ignore.
            return None

        except requests.RequestException:
            # Si le site est hors ligne ou coupe la connexion, on ignore silencieusement.
            return None

    def scan(self, target_url, wordlist_path=None):
        """
        [Moteur de Scan]
        Orchestre le scan en utilisant plusieurs threads pour aller vite.
        """
        # Liste de secours (Fallback) si l'utilisateur n'a pas de fichier dictionnaire.
        # Ce sont les dossiers les plus critiques à vérifier absolument.
        default_paths = [
            "admin", "login", "dashboard", "config", "backup", "uploads", "images",
            "assets", "includes", "api", "test", "administrator", "wp-admin",
            "robots.txt", "sitemap.xml", ".env", ".git", "server-status", "phpmyadmin"
        ]
        
        paths_to_test = []

        # 1. Chargement de la Wordlist (Dictionnaire)
        if wordlist_path and os.path.exists(wordlist_path):
            self.style.notify_info(f"Chargement de la wordlist : {wordlist_path}")
            try:
                # encoding='utf-8' et errors='ignore' pour éviter de planter sur un caractère bizarre
                with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                    # On lit tout le fichier et on nettoie les espaces
                    paths_to_test = [line.strip() for line in f if line.strip()]
            except Exception as e:
                self.style.notify_error(f"Erreur de lecture du fichier : {e}")
                return []
        else:
            self.style.notify_info("Aucune wordlist fournie. Utilisation de la liste par défaut (Top 20).")
            paths_to_test = default_paths

        self.style.notify_info(f"Démarrage du scan Web sur {target_url}...")
        self.style.notify_info(f"Chemins à tester : {len(paths_to_test)} (Mode Multi-thread)")
        
        found_urls = []
        
        # 2. Lancement du Multi-threading
        # On lance 20 requêtes en parallèle.
        # Attention : Ne pas mettre un chiffre trop haut (ex: 100) pour ne pas faire tomber le site (DDoS involontaire).
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            
            # On prépare toutes les requêtes
            futures = {executor.submit(self.check_path, target_url, path): path for path in paths_to_test}
            
            # On traite les réponses dès qu'elles arrivent
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    url, status = result
                    found_urls.append(result)
                    
                    # Feedback immédiat pour l'utilisateur
                    if status == 200:
                        print(f"   [+] Trouvé (200) : {url}")
                    elif status == 403:
                        print(f"   [!] Interdit (403): {url}")

        return found_urls

    def display_results(self, results):
        """
        Affiche le bilan final propre.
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
            # Correction automatique du protocole
            if not url_input.startswith("http"):
                url_input = "http://" + url_input
                
            # Demande de wordlist
            wordlist_input = input("Chemin vers une wordlist (Entrée pour défaut) > ").strip()
            wordlist = wordlist_input if wordlist_input else None
            
            # Action !
            found = scanner.scan(url_input, wordlist)
            scanner.display_results(found)
            
        else:
            scanner.style.notify_error("URL manquante.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")