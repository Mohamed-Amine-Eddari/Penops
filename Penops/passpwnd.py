"""
Module: passpwnd.py
Description: Vérifie si un mot de passe a été compromis dans une fuite de données (Data Breach).
             
             Sécurité (Concept de k-Anonymity) :
             Ce script ne transmet JAMAIS votre mot de passe (ni même son hash complet) à l'API.
             1. Il calcule le hash SHA-1 du mot de passe en local.
             2. Il n'envoie que les 5 premiers caractères du hash au serveur.
             3. Le serveur renvoie une liste de centaines de hashs qui commencent par ces 5 caractères.
             4. Le script cherche le reste de votre hash dans cette liste, localement.
             
             C'est mathématiquement impossible pour le serveur de connaître votre mot de passe.

Auteur:  MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys
import os
import hashlib  # Pour calculer l'empreinte numérique (hash) du mot de passe
import requests # Pour interroger l'API HaveIBeenPwned
from tool_style import ToolStyle

class BreachChecker:
    """
    Classe responsable de la vérification sécurisée des mots de passe.
    """

    def __init__(self):
        self.style = ToolStyle()

    def check_password(self, password):
        """
        Vérifie si le mot de passe est dans la base de données PwnedPasswords.
        
        Args:
            password (str): Le mot de passe en clair à tester.
            
        Returns:
            int: Le nombre de fois que ce mot de passe a été vu dans des fuites (0 = Sûr).
        """
        # --- ÉTAPE 1 : HACHAGE SHA-1 ---
        # L'API HaveIBeenPwned utilise exclusivement l'algorithme SHA-1.
        # .encode('utf-8') : Transforme le texte en octets (byte string).
        # .hexdigest() : Récupère le hash sous forme de chaîne hexadécimale.
        # .upper() : L'API demande des majuscules.
        sha1password = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        
        # --- ÉTAPE 2 : DÉCOUPAGE (k-Anonymity) ---
        # On coupe le hash en deux parties :
        # - prefix : Les 5 premiers caractères (ce qu'on envoie).
        # - suffix : Tout le reste (ce qu'on garde secret).
        prefix, suffix = sha1password[:5], sha1password[5:]
        
        try:
            # --- ÉTAPE 3 : REQUÊTE API ---
            # On demande au serveur : "Donne-moi tous les hashs compromis qui commencent par ce préfixe".
            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            response = requests.get(url, timeout=5)
            
            if response.status_code != 200:
                self.style.notify_error(f"Erreur API : Code {response.status_code}")
                return 0
                
            # --- ÉTAPE 4 : ANALYSE LOCALE ---
            # La réponse du serveur est une liste de lignes texte au format : SUFFIXE:COMPTE
            # Exemple de réponse :
            # 0018A45C4D9:1
            # 00D4F6612FA:584
            # ...
            
            # On découpe chaque ligne reçue pour séparer le suffixe du compteur
            hashes = (line.split(':') for line in response.text.splitlines())
            
            # On parcourt cette liste pour voir si NOTRE suffixe (la partie secrète) s'y trouve.
            for h, count in hashes:
                if h == suffix:
                    # BINGO (ou plutôt DOMMAGE) : Notre hash complet existe dans la base.
                    return int(count)
            
            # Si on a fini la boucle sans trouver le suffixe, le mot de passe est sûr.
            return 0
            
        except requests.exceptions.RequestException as e:
            # Gestion des erreurs de connexion (pas d'internet, DNS down...)
            self.style.notify_error(f"Erreur de connexion internet : {e}")
            return -1 # Code d'erreur spécial

    def display_results(self, password, count):
        """
        Affiche le résultat avec un code couleur clair pour l'utilisateur.
        """
        print("\n" + "-"*50)
        
        if count > 0:
            # ALERTE ROUGE : Le mot de passe est connu des pirates.
            self.style.notify_error("DANGER : MOT DE PASSE COMPROMIS !")
            print(f"\nCe mot de passe apparait {count} fois dans des fuites de données publiques.")
            print("Conseil de sécurité : Changez ce mot de passe immédiatement.")
            
        elif count == 0:
            # SUCCÈS VERT : Le mot de passe est inconnu.
            self.style.notify_success("BONNE NOUVELLE : Mot de passe non trouvé.")
            print("\nCe mot de passe n'apparait dans aucune base de données de piratage connue.")
            print("Il semble sûr (mais n'oubliez pas d'utiliser des caractères spéciaux).")
            
        else:
            # Cas d'erreur réseau (-1)
            self.style.notify_warning("Impossible de vérifier le mot de passe (Problème de connexion).")
            
        print("-"*50 + "\n")

# --- Zone de Test (Exécuté si lancé directement) ---
if __name__ == "__main__":
    try:
        checker = BreachChecker()
        checker.style.print_banner()
        print("--- TEST : Password Breach Checker (Penops) ---\n")
        print("Note de sécurité : Votre mot de passe est haché localement.")
        print("Seuls les 5 premiers caractères du hash sont envoyés à l'API (k-Anonymity).\n")
        
        user_pass = input("Entrez un mot de passe à tester : ")
        
        if user_pass:
            checker.style.notify_info("Hachage et vérification en cours...")
            count = checker.check_password(user_pass)
            checker.display_results(user_pass, count)
        else:
            checker.style.notify_error("Mot de passe vide.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")