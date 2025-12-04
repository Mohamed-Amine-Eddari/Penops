
"""
Module: hashcracker.py
Description: Outil de cassage de mots de passe par dictionnaire (Brute-force).
             Supporte MD5, SHA1, SHA256.
             Optimisé pour les gros fichiers (lecture ligne par ligne).
             Fait partie du framework Penops.
Auteur: El kazbari Haitam & Mohamed Amine Eddari
"""

import sys
import os
import hashlib
import time

# --- IMPORTATION UNIVERSELLE ---
try:
    current_folder = os.path.dirname(os.path.abspath(__file__))
    if current_folder not in sys.path:
        sys.path.append(current_folder)
    from tool_style import ToolStyle
except ImportError as e:
    print(f"\n[!] Erreur Critique : Impossible d'importer 'tool_style.py'")
    sys.exit(1)

class HashCracker:
    """
    Classe responsable du craquage de hashs cryptographiques.
    """

    def __init__(self):
        self.style = ToolStyle()

    def identify_hash_type(self, hash_str):
        """
        Devine le type de hash en fonction de sa longueur (Heuristique simple).
        Args:
            hash_str (str): Le hash à analyser.
        Returns:
            str: Le nom de l'algorithme ('md5', 'sha1', 'sha256') ou 'Inconnu'.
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
        Tente de casser le hash en utilisant une wordlist.
        Args:
            target_hash (str): Le hash cible.
            wordlist_path (str): Chemin vers le fichier dictionnaire.
            algorithm (str): 'auto' ou le nom de l'algo ('md5', etc.).
        Returns:
            str: Le mot de passe en clair si trouvé, sinon None.
        """
        # 1. Détermination de l'algorithme
        if algorithm == "auto":
            algo_name = self.identify_hash_type(target_hash)
            if algo_name == "Inconnu":
                self.style.notify_error("Impossible de déterminer le type de hash (longueur inconnue).")
                return None
        else:
            algo_name = algorithm.lower()

        self.style.notify_info(f"Cible : {target_hash}")
        self.style.notify_info(f"Algorithme détecté/choisi : {algo_name.upper()}")
        self.style.notify_info("Démarrage de l'attaque par dictionnaire...")

        # Vérification si l'algo existe dans hashlib
        if not hasattr(hashlib, algo_name):
            self.style.notify_error(f"Algorithme '{algo_name}' non supporté par hashlib.")
            return None

        start_time = time.time()
        count = 0

        try:
            # 2. Ouverture du fichier en mode lecture (streaming)
            # errors='ignore' ou encoding='latin-1' est CRUCIAL pour les wordlists comme rockyou.txt
            # car elles contiennent souvent des caractères binaires bizarres qui font planter utf-8.
            with open(wordlist_path, "r", encoding="latin-1") as file:
                
                for line in file:
                    word = line.strip()
                    count += 1
                    
                    # Affiche la progression tous les 5000 mots (pour ne pas ralentir le script)
                    if count % 5000 == 0:
                        # \r permet d'écraser la ligne précédente
                        sys.stdout.write(f"\r[*] Mots testés : {count} ...")
                        sys.stdout.flush()

                    # 3. Calcul du hash
                    # On encode le mot en bytes avant de hacher
                    word_bytes = word.encode('utf-8')
                    
                    # Utilisation dynamique de la fonction (ex: hashlib.md5(word))
                    hasher = getattr(hashlib, algo_name)(word_bytes)
                    calculated_hash = hasher.hexdigest()

                    # 4. Comparaison
                    if calculated_hash == target_hash:
                        duration = time.time() - start_time
                        sys.stdout.write("\n") # Saut de ligne pour nettoyer l'affichage
                        self.style.notify_success(f"MOT DE PASSE TROUVÉ en {duration:.2f}s !")
                        self.style.notify_success(f"Hash : {target_hash}")
                        self.style.notify_success(f"Cleartext : {word}")
                        return word

            # Si on arrive ici, c'est que la boucle est finie sans succès
            sys.stdout.write("\n")
            self.style.notify_error(f"Échec. Mot de passe non trouvé dans la liste ({count} mots testés).")
            return None

        except FileNotFoundError:
            self.style.notify_error(f"Fichier wordlist introuvable : {wordlist_path}")
            return None
        except KeyboardInterrupt:
            print("\n[!] Interruption par l'utilisateur.")
            return None
        except Exception as e:
            self.style.notify_error(f"Erreur inattendue : {e}")
            return None

# --- Zone de Test ---
if __name__ == "__main__":
    try:
        cracker = HashCracker()
        print("\n--- TEST : Hash Cracker (Penops) ---")
        
        # Saisie du hash
        target = input("Entrez le HASH à casser : ").strip().lower()
        
        if target:
            # Saisie de la wordlist
            wlist = input("Chemin de la wordlist (ex: wordlist.txt) : ").strip()
            
            # Pour le test rapide, on peut créer un fichier temporaire si l'utilisateur n'en a pas
            if not wlist and not os.path.exists("test_wordlist.txt"):
                print("[*] Création d'une wordlist de test temporaire...")
                with open("test_wordlist.txt", "w") as f:
                    f.write("password\n123456\nadmin\nqwerty\nsupersecret\n")
                wlist = "test_wordlist.txt"
            
            if wlist:
                cracker.crack(target, wlist)
            else:
                cracker.style.notify_error("Chemin de wordlist manquant.")
        else:
            cracker.style.notify_error("Hash manquant.")

    except KeyboardInterrupt:

        print("\n[!] Arrêt par l'utilisateur.")
