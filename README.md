# PenOps v2 — Pentest Toolkit

Framework CLI modulaire couvrant l'intégralité d'un test d'intrusion : reconnaissance, audit web, exploitation, post-exploitation et rapport PDF.

> **Usage légal uniquement.** N'utilisez cet outil que sur des systèmes pour lesquels vous disposez d'une autorisation explicite.

---

## Installation

```bash
git clone https://github.com/HAITAMELKAZBARI/PENTEST_TOOLKIT/
cd PENTEST_TOOLKIT/
chmod +x setup.sh
sudo ./setup.sh
sudo python PenOps_Pack/main.py
```

### Variables d'environnement

| Variable         | Module        | Rôle                                                   |
|------------------|---------------|--------------------------------------------------------|
| `SHODAN_API_KEY` | `shodan_scan` | Évite la saisie interactive                            |
| `NVD_API_KEY`    | `cve_search`  | Multiplie la vitesse NVD par 10 (clé gratuite au NIST) |

---

## Modules — Reconnaissance

| # | Fichier | Classe | Description |
|---|---------|--------|-------------|
| 1 | `network_scanner.py` | `NetworkScanner` | Découverte ARP sur un sous-réseau. Enrichit chaque hôte avec résolution DNS inverse et lookup OUI du fabricant. |
| 2 | `port_scanner.py` | `PortScanner` | TCP connect scan multithreadé (256 workers). Banner grabbing sur chaque port ouvert avec extraction de version par regex. |
| 3 | `shodan_scan.py` | `ShodanScanner` | Requêtes OSINT via l'API Shodan : ports indexés, CVEs connues, hostnames, organisation, pays. |
| 4 | `passpwnd.py` | `BreachChecker` | Vérifie un mot de passe contre la base HIBP via k-anonymity SHA-1. Le mot de passe complet ne quitte jamais la machine. |
| 5 | `url_enum.py` | `UrlEnum` | Bruteforce de chemins web multithreadé (40 workers). Fallback GET si HEAD est bloqué (405). Wordlist intégrée de 2 000+ chemins. |
| 6 | `cve_search.py` | `CVESearcher` | Recherche dans la base NVD v2 (NIST) par identifiant CVE ou par mot-clé produit. Pagination automatique, tri par CVSS décroissant. |
| 7 | `cve_scan.py` | `VulnScanner` | Orchestrateur : scan de ports → extraction de versions par banner grab → recherche CVE NVD pour chaque service détecté. |
| 8 | `hashcracker.py` | `HashCracker` | Crack par dictionnaire en multiprocessing (ProcessPoolExecutor). Supporte MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt. Mode mangling optionnel (capitalize, leet, suffixes numériques). |

---

## Modules — Audit Web

| Fichier | Classe | Description |
|---------|--------|-------------|
| `web_vuln_scanner.py` | `WebVulnScanner` | Orchestrateur des trois sous-scanners web. Agrège les résultats en un seul rapport avec comptage total des vulnérabilités. |
| `xss_scanner.py` | `XSSScanner` | XSS réfléchi sur paramètres GET et formulaires POST. 16 payloads couvrant les balises classiques, attributs d'événements, SVG, HTML5 et contournements d'encodage. Détection par réflexion du payload dans la réponse. |
| `sqli_scanner.py` | `SQLiScanner` | Injection SQL via trois techniques en cascade : error-based (signatures DBMS dans la réponse), boolean-based (comparaison de longueur vrai/faux), time-based (SLEEP/WAITFOR ≥ 4.5s). Chaque finding est enregistré avec paramètre, type et payload. |
| `ssti_scanner.py` | `SSTIScanner` | Server-Side Template Injection. 21 payloads couvrant Jinja2, FreeMarker, Smarty, Thymeleaf, ERB, Razor et autres. Détection anti-faux-positif : le résultat `2674` doit être présent mais le payload lui-même absent (le moteur a évalué l'expression). |

---

## Modules — Post-Exploitation

| # | Fichier | Classe | Description |
|---|---------|--------|-------------|
| 12 | `shell_session.py` | `ShellSession` | Couche de transport unifiée SSH (paramiko) ou locale (subprocess). Interface unique `exec(cmd)` utilisée par tous les modules post-ex. Supporte upload/download SFTP. |
| 13 | `exploit.py` | `ExploitEngine` | À partir des CVEs détectées, génère des suggestions d'exploitation : mapping statique vers 8 modules Metasploit, intégration `searchsploit --json`, payloads reverse shell prêts à l'emploi (bash, python, nc, PowerShell). |
| 14 | `local_enum.py` | `LocalEnumerator` | Énumération post-accès complète. Détecte l'OS, collecte users/SUID/capabilities/cron/NFS (Linux) ou services/registre/tâches (Windows). Lance LinPEAS/WinPEAS en mémoire et priorise les findings par criticité. |
| 15 | `privesc.py` | `PrivescEngine` | Analyse les résultats d'énumération et produit des vecteurs d'élévation de privilèges avec commandes exactes. 8 vecteurs Linux (sudo NOPASSWD, SUID GTFOBins, capabilities, cron, kernel, NFS, passwd, PATH) et 4 vecteurs Windows (unquoted paths, SeImpersonatePrivilege, registre, tâches planifiées). |
| 16 | `collection.py` | `DataCollector` | Exfiltration silencieuse vers `~/penops_loot/<cible>_<ts>/`. Collecte shadow/passwd/sudoers, clés SSH, historiques, fichiers .env, wp-config, credentials AWS (Linux) ou ruches SAM/SYSTEM, Unattend.xml, mots de passe VNC/WiFi (Windows). Extraction automatique de secrets par regex. |
| 17 | `persistence.py` | `PersistenceManager` | Installe des mécanismes de persistance et les log dans `cleanup_log.json` pour un nettoyage propre. 5 mécanismes Linux (cron, bashrc, SSH key, systemd, profile.d) et 3 Windows (registre Run, schtasks, Startup folder). |
| 18 | `cover_tracks.py` | `TracksCleaner` | Efface les artefacts post-exploitation sur la cible. Truncate des logs système, suppression des lignes IP dans auth.log, vidage wtmp/utmp/historique bash (Linux) ou wevtutil sur les journaux d'événements (Windows). Supporte `shred` pour les fichiers droppés et restauration de timestamps. |

---

## Utilitaires

| Fichier | Classe | Description |
|---------|--------|-------------|
| `pdf_report.py` | `PenOpsReportBuilder` | Génère un rapport PDF professionnel (ReportLab A4). Couverture sombre, résumé exécutif avec métriques clés, sections conditionnelles selon les données disponibles, numéros de page et classification en pied de page. Intègre les données de reconnaissance et de post-exploitation. |
| `usage_tracker.py` | `UsageTracker` | Enregistre chaque utilisation d'outil dans `logs/usage_log.json` (timestamp, cible, statut, durée, résumé). Expose un historique tabulaire et des statistiques agrégées par outil et par cible. |
| `tool_style.py` | `ToolStyle` | Centralise l'affichage console : notifications colorées (colorama), barre de progression inline, tableau ASCII, log fichier optionnel, mode debug et timestamps. |

---

## Avertissement légal

Outil conçu pour des tests d'intrusion autorisés, des environnements de labs et la formation en cybersécurité. Toute utilisation sur des systèmes sans autorisation explicite est illégale.
