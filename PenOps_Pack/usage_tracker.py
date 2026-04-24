"""
Module  : usage_tracker.py
Version : 1.0
Description : Suivi persistant des utilisations d'outils du framework PenOps.
              Chaque appel d'outil est enregistré dans un fichier JSON local
              avec : timestamp, outil, cible, statut, durée, résumé.

              Interface :
                tracker = UsageTracker()
                ctx = tracker.start("port_scan", "192.168.1.1")
                ... exécution ...
                ctx.finish(status="success", summary="12 ports ouverts")
              
              Consultation :
                tracker.display_history()     # tableau complet
                tracker.display_stats()       # stats par outil/cible
"""

import os
import json
import time
import datetime
from typing import Optional, Dict, Any, List

try:
    from colorama import Fore, Style
    _C = True
except ImportError:
    class _S:
        def __getattr__(self, _): return ""
    Fore = Style = _S()
    _C = False


# ─── Chemin du fichier de log ────────────────────────────────────────────────
_BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
_LOGS_DIR    = os.path.join(_BASE_DIR, "..", "logs")
_LOG_FILE    = os.path.join(_LOGS_DIR, "usage_log.json")

# Noms lisibles pour l'affichage
TOOL_LABELS = {
    "network_scan" : "Scan Réseau (ARP)",
    "port_scan"    : "Scan de Ports",
    "shodan"       : "OSINT Shodan",
    "pass_check"   : "Password Breach",
    "url_enum"     : "URL Enum / DirBuster",
    "cve_search"   : "Recherche CVE",
    "vuln_scan"    : "Scan Vulnérabilités",
    "hash_crack"   : "Hash Cracker",
    "web_scan"     : "Scanner Web (XSS/SQLi/SSTI)",
}

STATUS_COLOR = {
    "success"     : Fore.GREEN,
    "error"       : Fore.RED,
    "interrupted" : Fore.YELLOW,
    "running"     : Fore.CYAN,
}


# ─── Contexte d'une exécution ────────────────────────────────────────────────

class UsageContext:
    """
    Objet retourné par UsageTracker.start().
    Appeler .finish() à la fin de l'opération pour enregistrer le résultat.
    """

    def __init__(self, tracker: "UsageTracker", entry_id: int, tool: str, target: str):
        self._tracker  = tracker
        self._id       = entry_id
        self._tool     = tool
        self._target   = target
        self._t_start  = time.monotonic()

    def finish(
        self,
        status : str = "success",
        summary: str = "",
    ) -> None:
        """
        Clôt l'enregistrement avec le statut final.

        Args:
            status  : "success" | "error" | "interrupted"
            summary : Description courte du résultat (ex: "12 ports ouverts")
        """
        duration = round(time.monotonic() - self._t_start, 2)
        self._tracker._update_entry(self._id, status, duration, summary)


# ─── Tracker principal ───────────────────────────────────────────────────────

class UsageTracker:
    """Gère le fichier de log JSON et expose l'API de suivi."""

    def __init__(self) -> None:
        os.makedirs(_LOGS_DIR, exist_ok=True)
        self._log: List[Dict[str, Any]] = self._load()

    # ── Persistence ──────────────────────────────────────────────────────────

    def _load(self) -> List[Dict[str, Any]]:
        if os.path.exists(_LOG_FILE):
            try:
                with open(_LOG_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return []
        return []

    def _save(self) -> None:
        try:
            with open(_LOG_FILE, "w", encoding="utf-8") as f:
                json.dump(self._log, f, indent=2, ensure_ascii=False)
        except IOError as e:
            print(f"{Fore.RED}[UsageTracker] Impossible d'écrire le log : {e}{Style.RESET_ALL}")

    # ── API publique ─────────────────────────────────────────────────────────

    def start(self, tool: str, target: str) -> UsageContext:
        """
        Démarre l'enregistrement d'une utilisation d'outil.

        Args:
            tool   : Clé de l'outil (ex: "port_scan")
            target : Cible (IP, URL, hash, etc.)

        Returns:
            UsageContext — appeler .finish() à la fin
        """
        entry: Dict[str, Any] = {
            "id"        : len(self._log) + 1,
            "timestamp" : datetime.datetime.now().isoformat(timespec="seconds"),
            "tool"      : tool,
            "target"    : target or "N/A",
            "status"    : "running",
            "duration"  : None,
            "summary"   : "",
        }
        self._log.append(entry)
        self._save()
        return UsageContext(self, entry["id"], tool, target)

    def _update_entry(self, entry_id: int, status: str, duration: float, summary: str) -> None:
        for entry in self._log:
            if entry["id"] == entry_id:
                entry["status"]   = status
                entry["duration"] = duration
                entry["summary"]  = summary
                break
        self._save()

    # ── Affichage ─────────────────────────────────────────────────────────────

    def display_history(self, last_n: int = 50) -> None:
        """Affiche les N dernières utilisations sous forme de tableau."""
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'─'*70}")
        print(f"  HISTORIQUE D'UTILISATION  ({len(self._log)} entrées total)")
        print(f"{'─'*70}{Style.RESET_ALL}")

        if not self._log:
            print(f"{Fore.YELLOW}  Aucune utilisation enregistrée.{Style.RESET_ALL}")
            return

        entries = self._log[-last_n:]
        # En-tête
        print(
            f"  {Fore.CYAN}{Style.BRIGHT}"
            f"{'#':<5} {'DATE':<20} {'OUTIL':<28} {'CIBLE':<22} {'STATUT':<12} {'DURÉE':<8} RÉSUMÉ"
            f"{Style.RESET_ALL}"
        )
        print(f"  {'─'*110}")

        for e in reversed(entries):   # plus récent en haut
            tool_label  = TOOL_LABELS.get(e["tool"], e["tool"])[:27]
            target      = str(e["target"])[:21]
            ts          = e["timestamp"][:19].replace("T", " ")
            status      = e["status"]
            sc          = STATUS_COLOR.get(status, "")
            duration    = f"{e['duration']}s" if e["duration"] is not None else "—"
            summary     = str(e.get("summary", ""))[:40]

            print(
                f"  {Fore.WHITE}{e['id']:<5}{Style.RESET_ALL}"
                f" {ts:<20}"
                f" {Fore.BLUE}{tool_label:<28}{Style.RESET_ALL}"
                f" {Fore.WHITE}{target:<22}{Style.RESET_ALL}"
                f" {sc}{status:<12}{Style.RESET_ALL}"
                f" {duration:<8}"
                f" {summary}"
            )

        print(f"{Fore.CYAN}{'─'*70}{Style.RESET_ALL}")

    def display_stats(self) -> None:
        """Affiche des statistiques agrégées par outil et par cible."""
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'─'*55}")
        print(f"  STATISTIQUES DE SESSION")
        print(f"{'─'*55}{Style.RESET_ALL}")

        if not self._log:
            print(f"{Fore.YELLOW}  Aucune donnée.{Style.RESET_ALL}")
            return

        # Agrégation par outil
        tool_counts: Dict[str, Dict[str, int]] = {}
        target_counts: Dict[str, int] = {}

        for e in self._log:
            t = e["tool"]
            s = e["status"]
            if t not in tool_counts:
                tool_counts[t] = {"success": 0, "error": 0, "interrupted": 0, "total": 0}
            tool_counts[t][s] = tool_counts[t].get(s, 0) + 1
            tool_counts[t]["total"] += 1

            tgt = e["target"]
            target_counts[tgt] = target_counts.get(tgt, 0) + 1

        # Par outil
        print(f"\n  {Fore.YELLOW}{Style.BRIGHT}Utilisations par outil :{Style.RESET_ALL}")
        print(f"  {'─'*53}")
        print(
            f"  {Fore.CYAN}{'OUTIL':<30} {'TOTAL':>6} {'OK':>6} {'ERR':>6} {'INT':>6}{Style.RESET_ALL}"
        )
        for tool, counts in sorted(tool_counts.items(), key=lambda x: -x[1]["total"]):
            label = TOOL_LABELS.get(tool, tool)[:29]
            print(
                f"  {label:<30}"
                f" {counts['total']:>6}"
                f" {Fore.GREEN}{counts.get('success', 0):>6}{Style.RESET_ALL}"
                f" {Fore.RED}{counts.get('error', 0):>6}{Style.RESET_ALL}"
                f" {Fore.YELLOW}{counts.get('interrupted', 0):>6}{Style.RESET_ALL}"
            )

        # Top cibles
        print(f"\n  {Fore.YELLOW}{Style.BRIGHT}Cibles les plus auditées :{Style.RESET_ALL}")
        print(f"  {'─'*40}")
        for tgt, cnt in sorted(target_counts.items(), key=lambda x: -x[1])[:10]:
            bar = Fore.CYAN + "█" * min(cnt, 30) + Style.RESET_ALL
            print(f"  {str(tgt):<25} {bar} {cnt}")

        print(f"\n{Fore.CYAN}{'─'*55}{Style.RESET_ALL}")

    def get_last_target(self) -> Optional[str]:
        """Retourne la dernière cible utilisée (utile pour pré-remplir les inputs)."""
        for e in reversed(self._log):
            if e.get("target") and e["target"] != "N/A":
                return e["target"]
        return None
