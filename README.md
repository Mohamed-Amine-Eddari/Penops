# PenOps v2 — Pentest Toolkit

Framework CLI modulaire regroupant des outils de reconnaissance, d'audit web et de crack hors-ligne.

## Installation

1. Clone the repository

```bash
git clone https://github.com/HAITAMELKAZBARI/PENTEST_TOOLKIT/
cd PENTEST_TOOLKIT/
```

2. Install dependencies
```bash
chmod +x setup.sh
sudo ./setup.sh
```
⚠️ Some modules (e.g., port scanning, CVE scanning) require root privileges.

3. Pour lancer l'outil 

```bash
sudo Penops
```


## Variables d'environnement optionnelles

| Variable          | Module         | Utilité                                                  |
|-------------------|----------------|----------------------------------------------------------|
| `SHODAN_API_KEY`  | `shodan_scan`  | Évite la saisie interactive de la clé                    |
| `NVD_API_KEY`     | `cve_search`   | Multiplie la vitesse NVD par 10 (clé gratuite au NIST)   |

## Modules

| # | Outil             | Description                                        |
|---|-------------------|----------------------------------------------------|
| 1 | NetworkScanner    | Découverte ARP + hostnames + vendor OUI            |
| 2 | PortScanner       | TCP connect + banner grabbing (extraction version) |
| 3 | ShodanScanner     | OSINT IP + recherche query + batch                 |
| 4 | BreachChecker     | HIBP k-anonymity (SHA-1)                           |
| 5 | UrlEnum           | DirBuster multi-thread (HEAD → GET fallback)       |
| 6 | CVESearcher       | NVD v2 API (officiel NIST)                         |
| 7 | VulnScanner       | Orchestrateur : Ports → Bannières → CVE            |
| 8 | HashCracker       | Multi-coeurs + NTLM + mangling + salt              |
| 9 | XSSScanner        | Reflected XSS (params GET + formulaires)           |

## Changements v1 → v2

- Migration CVE CIRCL → **NVD v2** (officiel NIST, CVSS v3.1 inclus)
- `PortScanner` fait maintenant du **banner grabbing** — indispensable pour `VulnScanner`
- `HashCracker` passe au **multiprocessing** (ProcessPoolExecutor, lookup O(1) sur Set)
- `BreachChecker` gagne une Session HTTP + retry exponentiel
- `NetworkScanner` enrichit les hôtes avec DNS inverse + OUI
- Fix des signatures incompatibles (`display_results`)
- Suppression des `except:` nus
- Paths d'export désormais absolus (relatifs au module)
- Ajout d'un `requirements.txt`

## Avertissement

Outil conçu dans un cadre académique / pentest autorisé. N'utiliser que sur des cibles dont vous avez l'autorisation explicite.
