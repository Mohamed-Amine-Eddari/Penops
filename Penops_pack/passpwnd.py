

"""
Module: passpwnd.py
Description: Vérifie si un mot de passe a été compromis dans une fuite de données (Data Breach).
             Utilise l'API 'Have I Been Pwned' via la méthode k-Anonymity.
             SÉCURITÉ : Le mot de passe en clair ne quitte JAMAIS cet ordinateur.
Auteur: TonNom
Version: 1.0
"""

import sys
import os
import hashlib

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

class BreachChecker:
    """
    Classe responsable de la vérification des mots de passe compromis via k-Anonymity.
    """

    def __init__(self):
        self.style = ToolStyle()

    def check_password(self, password):
        """
        Vérifie si le mot de passe est dans la base de données PwnedPasswords.
        
        Méthode sécurisée (k-Anonymity) :
        1. Hash le mot de passe en SHA-1.
        2. Envoie seulement les 5 premiers caractères du hash à l'API.
        3. Compare localement le reste du hash avec la liste renvoyée.
        
        Args:
            password (str): Le mot de passe à tester.
            
        Returns:
            int: Le nombre de fois que le mot de passe a été vu (0 si sûr).
        """
        # 1. Hachage SHA-1 du mot de passe (encodage UTF-8 requis)
        # hexdigest() retourne le hash en hexadécimal, upper() pour mettre en majuscules (requis par l'API)
        sha1password = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        
        # 2. Découpage du hash (Préfixe de 5 chars, Suffixe pour le reste)
        prefix, suffix = sha1password[:5], sha1password[5:]
        
        try:
            # Appel API avec seulement le préfixe (k-Anonymity)
            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            response = requests.get(url, timeout=5)
            
            if response.status_code != 200:
                self.style.notify_error(f"Erreur API : Code {response.status_code}")
                return 0
                
            # 3. Traitement de la réponse (Liste de suffixes et de comptes)
            # La réponse ressemble à : "0018A45C4D9:1" (Suffixe:NombreDeFois)
            hashes = (line.split(':') for line in response.text.splitlines())
            
            # On cherche si NOTRE suffixe est dans la liste reçue
            for h, count in hashes:
                if h == suffix:
                    return int(count)
            
            return 0
            
        except requests.exceptions.RequestException as e:
            self.style.notify_error(f"Erreur de connexion internet : {e}")
            return -1 # Code d'erreur interne

    def display_results(self, password, count):
        """
        Affiche le résultat avec le code couleur approprié.
        """
        print("\n" + "-"*50)
        
        if count > 0:
            # ALERTE ROUGE : Mot de passe compromis
            self.style.notify_error("DANGER : MOT DE PASSE COMPROMIS !")
            print(f"\nCe mot de passe apparait {count} fois dans des fuites de données.")
            print("Conseil : Changez ce mot de passe immédiatement s'il est utilisé.")
        elif count == 0:
            # SUCCÈS VERT : Mot de passe non trouvé
            self.style.notify_success("BONNE NOUVELLE : Mot de passe non trouvé.")
            print("\nCe mot de passe n'apparait dans aucune base de données publique connue.")
            print("Il semble sûr (pour l'instant).")
        else:
            self.style.notify_warning("Impossible de vérifier le mot de passe (Erreur réseau).")
            
        print("-"*50 + "\n")

# --- Zone de Test ---
if __name__ == "__main__":
    try:
        checker = BreachChecker()
        checker.style.print_banner()
        print("--- TEST : Password Breach Checker (Penops) ---\n")
        print("Note de sécurité : Votre mot de passe est haché localement.")
        print("Seuls les 5 premiers caractères du hash sont envoyés à l'API.\n")
        
        user_pass = input("Entrez un mot de passe à tester : ")
        
        if user_pass:
            checker.style.notify_info("Hachage et vérification en cours...")
            count = checker.check_password(user_pass)
            checker.display_results(user_pass, count)
        else:
            checker.style.notify_error("Mot de passe vide.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")