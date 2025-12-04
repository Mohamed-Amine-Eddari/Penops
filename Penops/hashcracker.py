"""
Module: hashcracker.py
Description: Outil de cassage de mots de passe par dictionnaire (Brute-force).
             Supporte les algorithmes : MD5, SHA1, SHA256.
             Fait partie du framework Penops.
Auteur:  MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys      # Interaction système (pour afficher la progression et gérer la sortie)
import os       # Interaction avec le système de fichiers (vérifier si la wordlist existe)
import hashlib  # Bibliothèque standard contenant les algo de hachage (md5, sha1, etc.)
import time     # Gestion du temps (pour chronométrer la vitesse du crack)
from tool_style import ToolStyle

class HashCracker:
    """
    Classe principale pour l'attaque de hashs.
    Elle compare un hash cible (inconnu) avec les hashs calculés à la volée
    à partir d'une liste de mots (dictionnaire).
    """

    def __init__(self):
        # Charge le module de style pour l'affichage (couleurs, bannières)
        self.style = ToolStyle()

    def identify_hash_type(self, hash_str):
        """
        [Fonction Utilitaire]
        Tente de deviner l'algorithme utilisé en comptant simplement les caractères du hash.
        C'est une méthode rapide (Heuristique) mais qui peut parfois se tromper.
        
        Rappel des longueurs standards (en hexadécimal) :
        - MD5    = 32 caractères (128 bits)
        - SHA1   = 40 caractères (160 bits)
        - SHA256 = 64 caractères (256 bits)
        """
        length = len(hash_str)
        if length == 32:
            return "md5"
        elif length == 40:
            return "sha1"
        elif length == 64:
            return "sha256"
        else:
            return "Inconnu"

    def crack(self, target_hash, wordlist_path, algorithm="auto"):
        """
        [Coeur du Programme]
        Lit un fichier dictionnaire ligne par ligne, hache chaque mot et le compare.
        
        Args:
            target_hash (str): Le hash que l'on veut casser.
            wordlist_path (str): Le chemin vers le fichier texte contenant les mots de passe potentiels.
            algorithm (str): 'auto' pour deviner, sinon 'md5', 'sha1', etc.
        """
        # --- 1. CONFIGURATION ET VÉRIFICATIONS ---
        
        # Si l'utilisateur laisse "auto", on essaie de deviner l'algo
        if algorithm == "auto":
            algo_name = self.identify_hash_type(target_hash)
            if algo_name == "Inconnu":
                self.style.notify_error("Impossible de déterminer le type de hash (longueur inconnue).")
                return None
        else:
            algo_name = algorithm.lower()

        # Affichage des informations de démarrage
        self.style.notify_info(f"Cible : {target_hash}")
        self.style.notify_info(f"Algorithme détecté/choisi : {algo_name.upper()}")
        self.style.notify_info("Démarrage de l'attaque par dictionnaire...")

        # Vérification de sécurité : est-ce que cet algo existe vraiment dans la librairie Python ?
        if not hasattr(hashlib, algo_name):
            self.style.notify_error(f"Algorithme '{algo_name}' non supporté par hashlib.")
            return None

        start_time = time.time() # On lance le chronomètre
        count = 0

        try:
            # --- 2. LECTURE OPTIMISÉE DU FICHIER ---
            
            # Pourquoi encoding="latin-1" ? C'est CRUCIAL.
            # Les grosses wordlists (comme rockyou.txt) contiennent souvent des caractères
            # bizarres ou binaires qui font planter l'encodage par défaut (utf-8).
            # "latin-1" accepte de lire n'importe quel octet sans planter le script.
            with open(wordlist_path, "r", encoding="latin-1") as file:
                
                # On lit le fichier ligne par ligne (streaming).
                # Cela permet de traiter des fichiers de 10 Go sans saturer la mémoire RAM.
                for line in file:
                    word = line.strip() # Enlève les espaces et retours à la ligne (\n) à la fin
                    count += 1
                    
                    # --- 3. GESTION DE L'AFFICHAGE ---
                    # On met à jour l'écran tous les 5000 mots seulement.
                    # Si on affichait chaque mot, le terminal serait illisible et le script très lent.
                    if count % 5000 == 0:
                        # \r (Carriage Return) remet le curseur au début de la ligne pour écraser le texte précédent
                        sys.stdout.write(f"\r[*] Mots testés : {count} ...")
                        sys.stdout.flush() # Force l'affichage immédiat

                    # --- 4. CALCUL DU HASH ---
                    
                    # hashlib travaille avec des 'bytes', pas des 'string'. On encode donc le mot.
                    word_bytes = word.encode('utf-8')
                    
                    # ASTUCE AVANCÉE : Appel dynamique de fonction.
                    # getattr(hashlib, "md5") revient à appeler hashlib.md5
                    # Cela permet d'utiliser la variable 'algo_name' pour choisir quelle fonction lancer.
                    hasher = getattr(hashlib, algo_name)(word_bytes)
                    
                    # .hexdigest() transforme le résultat binaire en chaîne lisible (ex: "5f4dcc3b...")
                    calculated_hash = hasher.hexdigest()

                    # --- 5. COMPARAISON ---
                    if calculated_hash == target_hash:
                        # BINGO ! Les hashs correspondent.
                        duration = time.time() - start_time
                        sys.stdout.write("\n") # On saute une ligne pour ne pas écrire par-dessus la progression
                        self.style.notify_success(f"MOT DE PASSE TROUVÉ en {duration:.2f}s !")
                        self.style.notify_success(f"Hash : {target_hash}")
                        self.style.notify_success(f"Cleartext (Mot de passe) : {word}")
                        return word

            # Si on sort de la boucle 'for', c'est qu'on a lu tout le fichier sans trouver de correspondance.
            sys.stdout.write("\n")
            self.style.notify_error(f"Échec. Mot de passe non trouvé dans la liste ({count} mots testés).")
            return None

        except FileNotFoundError:
            self.style.notify_error(f"Fichier wordlist introuvable : {wordlist_path}")
            return None
        except KeyboardInterrupt:
            # Gestion propre du CTRL+C pour arrêter le script proprement
            print("\n[!] Interruption par l'utilisateur.")
            return None
        except Exception as e:
            self.style.notify_error(f"Erreur inattendue : {e}")
            return None

# --- Zone de Test (Exécuté seulement si on lance ce fichier directement) ---
if __name__ == "__main__":
    try:
        cracker = HashCracker()
        print("\n--- TEST : Hash Cracker (Penops) ---")
        
        # 1. Demande du hash à l'utilisateur
        target = input("Entrez le HASH à casser : ").strip().lower()
        
        if target:
            # 2. Demande du fichier dictionnaire
            wlist = input("Chemin de la wordlist (ex: wordlist.txt) : ").strip()
            
            # Création automatique d'un fichier de test si l'utilisateur n'a rien
            # Utile pour vérifier que le script marche sans télécharger de wordlist
            if not wlist and not os.path.exists("test_wordlist.txt"):
                print("[*] Création d'une wordlist de test temporaire...")
                with open("test_wordlist.txt", "w") as f:
                    f.write("password\n123456\nadmin\nqwerty\nsupersecret\n")
                wlist = "test_wordlist.txt"
            
            if wlist:
                # Lancement de la méthode principale
                cracker.crack(target, wlist)
            else:
                cracker.style.notify_error("Chemin de wordlist manquant.")
        else:
            cracker.style.notify_error("Hash manquant.")

    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")