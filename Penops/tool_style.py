"""
Module: tool_style.py
Description: Module de gestion de l'interface utilisateur (UI) en ligne de commande.
             Il s'occupe de tout ce qui est "cosmétique" : couleurs, bannières, formatage.
             L'objectif est d'avoir un affichage uniforme et professionnel dans tout le framework.
Auteur:  MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys
import os
# Colorama est la librairie standard pour mettre de la couleur dans le terminal.
# Fore  = Foreground (Couleur du texte)
# Style = Style du texte (Gras, Normal, etc.)
from colorama import init, Fore, Style

class ToolStyle:
    """
    Classe "Cosmétique".
    Elle centralise toutes les méthodes d'affichage pour éviter de répéter les codes couleurs partout.
    """

    def __init__(self):
        """
        Constructeur : Prépare le moteur de couleurs.
        
        CRUCIAL : init(autoreset=True)
        Cela signifie "remets la couleur par défaut (blanc/gris) automatiquement après chaque print".
        Sans ça, si on écrit une erreur en rouge, tout le reste du terminal resterait rouge jusqu'à la fin !
        """
        init(autoreset=True)

    def print_banner(self):
        """
        Affiche le logo ASCII Art au démarrage.
        Donne une identité visuelle "Hacker/Cyberpunk" à l'outil.
        """
        # r"""...""" permet d'écrire une chaîne brute (raw) sur plusieurs lignes 
        # sans que les antislashes '\' ne soient interprétés comme des caractères spéciaux.
        banner = r"""
    ____                             
   / __ \___  ____  ____  ____  _____
  / /_/ / _ \/ __ \/ __ \/ __ \/ ___/
 / ____/  __/ / / / /_/ / /_/ (__  ) 
/_/    \___/_/ /_/\____/ .___/____/  
                      /_/            
        """
        # Fore.CYAN = Texte bleu clair néon
        # Style.BRIGHT = Texte gras/brillant pour faire ressortir le logo
        print(Fore.CYAN + Style.BRIGHT + banner)
        
        print(Fore.WHITE + "      --==[ Penops Framework ]==--")
        print(Fore.WHITE + "      --==[ Created by : MOHAMED AMINE EDDARI & HAITAM EL KAZBARI  ]==--")
        print("\n" + "="*50 + "\n")

    def notify_success(self, message):
        """
        Format standard pour une bonne nouvelle (Ex: Port ouvert, mot de passe trouvé).
        Affiche un [+] vert brillant.
        """
        # Fore.RESET sert de sécurité supplémentaire pour arrêter la couleur
        print(f"{Fore.GREEN}{Style.BRIGHT}[+] {Fore.RESET}{Style.NORMAL}{message}")

    def notify_error(self, message):
        """
        Format standard pour une erreur critique (Ex: Connexion échouée, fichier introuvable).
        Affiche un [-] rouge brillant.
        """
        print(f"{Fore.RED}{Style.BRIGHT}[-] {Fore.RESET}{Style.NORMAL}{message}")

    def notify_warning(self, message):
        """
        Format standard pour un avertissement (Ex: Code 403 Forbidden, scan long).
        Affiche un [!] jaune brillant.
        """
        print(f"{Fore.YELLOW}{Style.BRIGHT}[!] {Fore.RESET}{Style.NORMAL}{message}")

    def notify_info(self, message):
        """
        Format standard pour une information neutre (Ex: "Scan en cours...", "Vérification...").
        Affiche un [*] bleu brillant.
        """
        print(f"{Fore.BLUE}{Style.BRIGHT}[*] {Fore.RESET}{Style.NORMAL}{message}")

# --- Zone de Test (Pour vérifier les couleurs sans lancer tout le programme) ---
if __name__ == "__main__":
    style = ToolStyle()
    style.print_banner()
    style.notify_info("Ceci est une info (Bleu)")
    style.notify_success("Ceci est un succès (Vert)")
    style.notify_warning("Ceci est un avertissement (Jaune)")
    style.notify_error("Ceci est une erreur (Rouge)")