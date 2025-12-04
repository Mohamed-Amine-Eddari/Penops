# -*- coding: utf-8 -*-

"""
Module: tool_style.py
Description: Ce module gère l'aspect esthétique et le formatage des logs
             pour le framework de pentesting Penops.
             Fait partie du package PenOps_pack.
Auteur: TonNom
Version: 1.0
"""

import sys
import os

# Gestion d'erreur d'importation pour colorama
try:
    from colorama import init, Fore, Style
except ImportError:
    print("\033[91m[!] Erreur Critique : Le module 'colorama' est manquant.\033[0m")
    print("[-] Veuillez exécuter : pip install -r requirement.txt")
    sys.exit(1)

class ToolStyle:
    """
    Classe responsable de l'interface utilisateur en ligne de commande (CLI).
    Gère les couleurs, les bannières et le formatage des notifications.
    """

    def __init__(self):
        """
        Constructeur de la classe.
        Initialise colorama avec autoreset=True.
        """
        init(autoreset=True)

    def print_banner(self):
        """
        Affiche la bannière ASCII Art du projet 'Penops'.
        Style : Cyberpunk / Slant
        Couleur : Cyan (Bright)
        """
        banner = r"""
    ____                             
   / __ \___  ____  ____  ____  _____
  / /_/ / _ \/ __ \/ __ \/ __ \/ ___/
 / ____/  __/ / / / /_/ / /_/ (__  ) 
/_/    \___/_/ /_/\____/ .___/____/  
                      /_/            
        """
        print(Fore.CYAN + Style.BRIGHT + banner)
        print(Fore.WHITE + "      --==[ Penops Framework v1.0 ]==--")
        print(Fore.WHITE + "      --==[ Created by You        ]==--")
        print("\n" + "="*50 + "\n")

    def notify_success(self, message):
        """Affiche un message de succès [+] en Vert."""
        print(f"{Fore.GREEN}{Style.BRIGHT}[+] {Fore.RESET}{Style.NORMAL}{message}")

    def notify_error(self, message):
        """Affiche un message d'erreur [-] en Rouge."""
        print(f"{Fore.RED}{Style.BRIGHT}[-] {Fore.RESET}{Style.NORMAL}{message}")

    def notify_warning(self, message):
        """Affiche un avertissement [!] en Jaune."""
        print(f"{Fore.YELLOW}{Style.BRIGHT}[!] {Fore.RESET}{Style.NORMAL}{message}")

    def notify_info(self, message):
        """Affiche une information [*] en Bleu."""
        print(f"{Fore.BLUE}{Style.BRIGHT}[*] {Fore.RESET}{Style.NORMAL}{message}")

# Section de test
if __name__ == "__main__":
    style = ToolStyle()
    style.print_banner()
    style.notify_info("Test du module PenOps_pack/tool_style.py")