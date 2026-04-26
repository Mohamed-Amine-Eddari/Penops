"""
Module: tool_style.py
Description: Module de gestion de l'interface utilisateur (UI) en ligne de commande.
             Gère le formatage ANSI, la standardisation des retours console,
             le logging fichier optionnel et les barres de progression.

AMÉLIORATIONS v2.1:
  - Ajout d'un système de logging vers fichier (optionnel)
  - Ajout d'une barre de progression (progress bar)
  - Ajout de print_table() pour afficher des données tabulaires
  - Ajout de print_section() pour les séparateurs visuels
  - Ajout d'un niveau DEBUG conditionnel
  - Timestamps optionnels sur les messages
  - Gestion gracieuse si colorama n'est pas installé
"""

import sys
import logging
import datetime
from typing import List, Tuple, Optional

try:
    from colorama import init, Fore, Style, Back
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    # Fallback silencieux si colorama absent — pas de crash
    class _Stub:
        def __getattr__(self, _): return ""
    Fore = Style = Back = _Stub()


class ToolStyle:
    """
    Classe cosmétique pour le framework Penops.
    Centralise les méthodes d'affichage sécurisées, colorées et loggables.
    """

    # Compteurs de session pour le rapport final
    _counts = {"success": 0, "error": 0, "warning": 0, "info": 0}

    def __init__(self, debug: bool = False, log_file: Optional[str] = None,
                 timestamps: bool = False) -> None:
        """
        Args:
            debug      : Active les messages DEBUG (désactivé par défaut en prod)
            log_file   : Chemin vers un fichier .log (None = pas de log fichier)
            timestamps : Préfixe chaque ligne avec l'heure HH:MM:SS
        """
        self.debug_mode = debug
        self.timestamps = timestamps

        if COLORAMA_AVAILABLE:
            init(autoreset=True)  # autoreset évite la fuite de couleur vers le shell

        # Windows cp1252 ne peut pas encoder les caractères Unicode (█, ░, →, ✓…)
        # utilisés dans les barres de progression et tableaux — on force UTF-8.
        if sys.platform == "win32":
            try:
                sys.stdout.reconfigure(encoding="utf-8", errors="replace")
                sys.stderr.reconfigure(encoding="utf-8", errors="replace")
            except AttributeError:
                pass

        # Configuration du logger Python standard (sortie fichier uniquement)
        self.logger = logging.getLogger("penops")
        self.logger.setLevel(logging.DEBUG if debug else logging.INFO)

        if log_file:
            handler = logging.FileHandler(log_file, encoding="utf-8")
            handler.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
            ))
            self.logger.addHandler(handler)
            # Désactive la propagation pour éviter les doublons console
            self.logger.propagate = False

    # ─────────────────────────────────────────────
    # AFFICHAGE BANNIÈRE
    # ─────────────────────────────────────────────

    def print_banner(self) -> None:
        """Affiche la bannière ASCII d'accueil du framework."""
        banner = r"""
    ____                             
   / __ \___  ____  ____  ____  _____
  / /_/ / _ \/ __ \/ __ \/ __ \/ ___/
 / ____/  __/ / / / /_/ / /_/ (__  ) 
/_/    \___/_/ /_/\____/ .___/____/  
                      /_/   v2.1 PRO         
        """
        print(Fore.CYAN + Style.BRIGHT + banner)
        print(Fore.WHITE + Style.BRIGHT + "      --==[ Penops Framework ]==--")
        print(Fore.CYAN + "─" * 50 + "\n")

    # ─────────────────────────────────────────────
    # MÉTHODES DE NOTIFICATION CORE
    # ─────────────────────────────────────────────

    def _prefix_time(self) -> str:
        """Retourne le préfixe horodatage si activé."""
        if self.timestamps:
            return Fore.WHITE + Style.DIM + datetime.datetime.now().strftime("%H:%M:%S") + " "
        return ""

    def notify_success(self, message: str) -> None:
        """[+] Message de succès — Vert."""
        self._counts["success"] += 1
        print(f"{self._prefix_time()}{Fore.GREEN}{Style.BRIGHT}[+]{Style.RESET_ALL} {message}")
        self.logger.info("[SUCCESS] %s", message)

    def notify_error(self, message: str) -> None:
        """[-] Message d'erreur — Rouge."""
        self._counts["error"] += 1
        print(f"{self._prefix_time()}{Fore.RED}{Style.BRIGHT}[-]{Style.RESET_ALL} {message}",
              file=sys.stderr)  # FIX: les erreurs vont sur stderr
        self.logger.error("[ERROR] %s", message)

    def notify_warning(self, message: str) -> None:
        """[!] Message d'avertissement — Jaune."""
        self._counts["warning"] += 1
        print(f"{self._prefix_time()}{Fore.YELLOW}{Style.BRIGHT}[!]{Style.RESET_ALL} {message}")
        self.logger.warning("[WARN] %s", message)

    def notify_info(self, message: str) -> None:
        """[*] Message d'information — Bleu."""
        self._counts["info"] += 1
        print(f"{self._prefix_time()}{Fore.BLUE}{Style.BRIGHT}[*]{Style.RESET_ALL} {message}")
        self.logger.info("[INFO] %s", message)

    def notify_debug(self, message: str) -> None:
        """[~] Message de debug — Magenta (affiché seulement si debug=True)."""
        if self.debug_mode:
            print(f"{self._prefix_time()}{Fore.MAGENTA}[~]{Style.RESET_ALL} {message}")
        self.logger.debug("[DEBUG] %s", message)

    def notify_found(self, message: str) -> None:
        """[>>] Message de découverte critique — Cyan bright (résultat important)."""
        print(f"{self._prefix_time()}{Fore.CYAN}{Style.BRIGHT}[>>]{Style.RESET_ALL} {message}")
        self.logger.info("[FOUND] %s", message)

    # ─────────────────────────────────────────────
    # HELPERS VISUELS
    # ─────────────────────────────────────────────

    def print_section(self, title: str, width: int = 50) -> None:
        """Affiche un séparateur visuel avec un titre centré."""
        print(f"\n{Fore.CYAN}{'─' * width}")
        print(f" {Style.BRIGHT}{title}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─' * width}{Style.RESET_ALL}")

    def print_table(self, headers: List[str], rows: List[Tuple], title: str = "") -> None:
        """
        Affiche un tableau formaté en console.
        
        Args:
            headers : Liste des en-têtes de colonnes
            rows    : Liste de tuples (une ligne = un tuple)
            title   : Titre optionnel du tableau
        """
        if not rows:
            self.notify_warning("Tableau vide — aucune donnée à afficher.")
            return

        # Calcul dynamique de la largeur de chaque colonne
        col_widths = [len(str(h)) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                if i < len(col_widths):
                    col_widths[i] = max(col_widths[i], len(str(cell)))

        separator = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"
        header_row = "|" + "|".join(
            f" {Fore.CYAN}{Style.BRIGHT}{str(h).ljust(col_widths[i])}{Style.RESET_ALL} "
            for i, h in enumerate(headers)
        ) + "|"

        if title:
            print(f"\n{Fore.YELLOW}{Style.BRIGHT} {title}{Style.RESET_ALL}")

        print(separator)
        print(header_row)
        print(separator)
        for row in rows:
            row_str = "|" + "|".join(
                f" {str(cell).ljust(col_widths[i])} " for i, cell in enumerate(row)
            ) + "|"
            print(row_str)
        print(separator)

    def print_progress(self, current: int, total: int, prefix: str = "Progression") -> None:
        """
        Affiche une barre de progression inline (sans saut de ligne).
        Compatible avec les boucles longues.
        
        Args:
            current : Valeur actuelle
            total   : Valeur maximale
            prefix  : Label affiché avant la barre
        """
        if total == 0:
            return

        percent = current / total
        bar_len = 30
        filled = int(bar_len * percent)
        bar = Fore.GREEN + "█" * filled + Fore.WHITE + "░" * (bar_len - filled)
        
        # \r écrase la ligne — flush=True force l'affichage immédiat
        print(
            f"\r{Fore.BLUE}[*]{Style.RESET_ALL} {prefix}: [{bar}{Style.RESET_ALL}] "
            f"{Fore.YELLOW}{current}/{total}{Style.RESET_ALL} "
            f"({percent:.0%})",
            end="", flush=True
        )
        if current >= total:
            print()  # Saut de ligne final quand terminé

    def print_session_summary(self) -> None:
        """Affiche un résumé des compteurs de la session en cours."""
        self.print_section("RÉSUMÉ DE SESSION")
        rows = [
            ("Succès",        self._counts["success"],  "✓"),
            ("Erreurs",       self._counts["error"],    "✗"),
            ("Avertissements",self._counts["warning"],  "!"),
            ("Informations",  self._counts["info"],     "i"),
        ]
        self.print_table(["Type", "Compteur", "Symbole"], rows, "Statistiques Console")


# ─────────────────────────────────────────────────────────────
# TESTS AUTONOMES
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import time

    style = ToolStyle(debug=True, timestamps=True, log_file="penops_test.log")
    style.print_banner()

    style.notify_info("Test d'information")
    style.notify_success("Test de succès")
    style.notify_warning("Test d'avertissement")
    style.notify_error("Test d'erreur")
    style.notify_debug("Test de debug (visible car debug=True)")
    style.notify_found("Ressource critique découverte : /admin")

    style.print_section("TEST TABLEAU")
    style.print_table(
        headers=["IP", "Port", "Service", "Statut"],
        rows=[
            ("192.168.1.1", 80, "HTTP", "Ouvert"),
            ("192.168.1.1", 443, "HTTPS", "Ouvert"),
            ("192.168.1.2", 22, "SSH", "Filtré"),
        ],
        title="Ports Découverts"
    )

    style.print_section("TEST BARRE DE PROGRESSION")
    for i in range(51):
        style.print_progress(i, 50, "Scan en cours")
        time.sleep(0.03)

    style.print_session_summary()
