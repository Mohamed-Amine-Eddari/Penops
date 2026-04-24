# PenOps v2 — Pentest Toolkit

Framework CLI modulaire couvrant l'intégralité d'un test d'intrusion, organisé par phase d'attaque.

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

## Phase 1 — Reconnaissance `[1] [3] [4]`

Collecte d'informations passive sur la cible avant tout contact direct.

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[1]` | `network_scanner.py` | `NetworkScanner` | Découverte ARP sur un sous-réseau. Enrichit chaque hôte avec résolution DNS inverse et lookup OUI du fabricant. |
| `[3]` | `shodan_scan.py` | `ShodanScanner` | Requêtes OSINT via l'API Shodan : ports indexés, CVEs connues, hostnames, organisation, pays. Aucun paquet envoyé à la cible. |
| `[4]` | `passpwnd.py` | `BreachChecker` | Vérifie un mot de passe contre la base HIBP via k-anonymity SHA-1. Le mot de passe complet ne quitte jamais la machine. |

---

## Phase 2 — Scan & Énumération `[2] [5] [6] [7] [9]`

Détection active des services exposés, des chemins accessibles et des vulnérabilités.

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[2]` | `port_scanner.py` | `PortScanner` | TCP connect scan multithreadé (256 workers). Banner grabbing sur chaque port ouvert avec extraction de version par regex. |
| `[5]` | `url_enum.py` | `UrlEnum` | Bruteforce de chemins web multithreadé (40 workers). Fallback GET si HEAD bloqué (405). Wordlist intégrée de 2 000+ chemins. |
| `[6]` | `cve_search.py` | `CVESearcher` | Recherche dans la base NVD v2 (NIST) par identifiant CVE ou par mot-clé produit. Pagination automatique, tri par CVSS décroissant. |
| `[7]` | `cve_scan.py` | `VulnScanner` | Orchestrateur : scan de ports → extraction de versions → recherche CVE NVD pour chaque service détecté. |
| `[9]` | `web_vuln_scanner.py` | `WebVulnScanner` | Orchestrateur des trois sous-scanners web. |
| | `xss_scanner.py` | `XSSScanner` | XSS réfléchi sur paramètres GET et formulaires POST. 16 payloads (script, attributs d'événements, SVG, HTML5, obfuscation). Détection par réflexion du payload dans la réponse. |
| | `sqli_scanner.py` | `SQLiScanner` | Injection SQL via trois techniques en cascade : error-based (signatures DBMS), boolean-based (comparaison vrai/faux), time-based (SLEEP ≥ 4.5s). |
| | `ssti_scanner.py` | `SSTIScanner` | Server-Side Template Injection. 21 payloads couvrant Jinja2, FreeMarker, Smarty, Thymeleaf, ERB, Razor et autres. Anti-faux-positif : vérifie que le moteur a évalué l'expression et non juste réfléchi le payload. |

---

## Phase 3 — Gain d'accès `[8] [13]`

Exploitation des vulnérabilités identifiées et cassage de credentials.

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[8]` | `hashcracker.py` | `HashCracker` | Crack par dictionnaire en multiprocessing. Supporte MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt. Mode mangling optionnel (capitalize, leet, suffixes numériques). |
| `[13]` | `exploit.py` | `ExploitEngine` | À partir des CVEs détectées, génère des suggestions : mapping vers 8 modules Metasploit, intégration `searchsploit --json`, payloads reverse shell prêts à l'emploi (bash, python, nc, PowerShell). |

---

## Phase 4 — Post-Exploitation `[12] [14] [15] [16]`

Énumération locale, élévation de privilèges et exfiltration de données après accès initial.

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[12]` | `shell_session.py` | `ShellSession` | Couche de transport unifiée SSH (paramiko) ou locale (subprocess). Interface unique `exec(cmd)` partagée par tous les modules post-ex. Supporte upload/download SFTP. |
| `[14]` | `local_enum.py` | `LocalEnumerator` | Énumération post-accès. Détecte l'OS, collecte users/SUID/capabilities/cron/NFS (Linux) ou services/registre/tâches (Windows). Lance LinPEAS/WinPEAS en mémoire et priorise les findings par criticité. |
| `[15]` | `privesc.py` | `PrivescEngine` | Analyse les résultats d'énumération et produit des vecteurs d'élévation de privilèges avec commandes exactes. 8 vecteurs Linux (sudo, SUID GTFOBins, capabilities, cron, kernel, NFS, passwd, PATH) et 4 Windows (unquoted paths, SeImpersonatePrivilege, registre, tâches). |
| `[16]` | `collection.py` | `DataCollector` | Exfiltration vers `~/penops_loot/<cible>/`. Collecte shadow/passwd, clés SSH, historiques, fichiers .env, credentials AWS (Linux) ou SAM/SYSTEM, Unattend.xml, mots de passe VNC/WiFi (Windows). Extraction automatique de secrets par regex. |

---

## Phase 5 — Maintien d'accès `[17]`

Installation de mécanismes de persistance sur la cible compromise.

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[17]` | `persistence.py` | `PersistenceManager` | 5 mécanismes Linux (cron, bashrc, SSH authorized_keys, systemd service, profile.d) et 3 Windows (registre Run, schtasks ONLOGON, Startup folder). Chaque installation est loggée dans `cleanup_log.json` pour un nettoyage propre ultérieur. |

---

## Phase 6 — Effacement des traces `[18]`

Suppression des artefacts laissés sur la cible en fin de mission.

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[18]` | `cover_tracks.py` | `TracksCleaner` | Truncate des logs système, suppression des lignes IP dans auth.log, vidage wtmp/utmp/historique bash (Linux) ou wevtutil sur les journaux d'événements (Windows). Supporte `shred` pour les fichiers droppés et restauration de timestamps via `touch -r`. |

---

## Utilitaires transversaux `[10] [11]`

| Menu | Fichier | Classe | Description |
|------|---------|--------|-------------|
| `[10]` | `pdf_report.py` | `PenOpsReportBuilder` | Rapport PDF professionnel (ReportLab A4). Couverture sombre, résumé exécutif, sections conditionnelles par phase, numéros de page et classification. Intègre les données de toutes les phases. |
| `[11]` | `usage_tracker.py` | `UsageTracker` | Enregistre chaque utilisation dans `logs/usage_log.json` (timestamp, cible, statut, durée, résumé). Affiche un historique tabulaire et des statistiques par outil et par cible. |
| | `tool_style.py` | `ToolStyle` | Affichage console unifié : notifications colorées, barre de progression, tableau ASCII, log fichier, mode debug. |

---

## Avertissement légal

Outil conçu pour des tests d'intrusion autorisés, des environnements de labs et la formation en cybersécurité. Toute utilisation sur des systèmes sans autorisation explicite est illégale.
