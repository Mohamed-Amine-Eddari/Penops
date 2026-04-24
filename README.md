# PenOps v3 — Pentest Toolkit

Framework CLI modulaire couvrant l'intégralité d'un test d'intrusion : reconnaissance, audit web, exploitation, post-exploitation et rapport PDF.

> **Usage légal uniquement.** N'utilisez cet outil que sur des systèmes pour lesquels vous disposez d'une autorisation écrite explicite.

---

## Installation

```bash
git clone https://github.com/HAITAMELKAZBARI/PENTEST_TOOLKIT/
cd PENTEST_TOOLKIT/
chmod +x setup.sh
sudo ./setup.sh
# puis :
sudo python PenOps_Pack/main.py
```

### Variables d'environnement

| Variable         | Module        | Rôle                                                   |
|------------------|---------------|--------------------------------------------------------|
| `SHODAN_API_KEY` | `shodan_scan` | Évite la saisie interactive                            |
| `NVD_API_KEY`    | `cve_search`  | Multiplie la vitesse NVD par 10 (clé gratuite au NIST) |

---

## NetworkScanner — `network_scanner.py`

```mermaid
flowchart TD
    A[scan cidr] --> B[Scapy ARP Request\nbroadcast /24]
    B --> C{Réponse ARP ?}
    C -- oui --> D[Extraire IP + MAC]
    D --> E[socket.gethostbyaddr\nDNS inverse]
    D --> F[Lookup OUI\nvendeur du fabricant]
    E & F --> G[Hôte enrichi\nip / mac / hostname / vendor]
    G --> H[display_results\ntableau ASCII]
    C -- non --> I[Ignoré]
```

---

## PortScanner — `port_scanner.py`

```mermaid
flowchart TD
    A[scan ip range] --> B[ThreadPoolExecutor\n256 workers]
    B --> C[_scan_port\nTCP connect]
    C --> D{Port ouvert ?}
    D -- oui --> E[_grab_banner\nsocket recv 1024]
    E --> F[_parse_version\nregex service/version]
    F --> G[Port entry\nport / state / service\nbanner / version]
    D -- fermé --> H[state=closed]
    G & H --> I[display_results\ntableau trié par port]
```

---

## ShodanScanner — `shodan_scan.py`

```mermaid
flowchart TD
    A[authenticate] --> B{SHODAN_API_KEY\nenv ou saisie ?}
    B --> C[shodan.Shodan client]
    C --> D[scan_ip host]
    D --> E[api.host ip]
    E --> F[Extraire ports\nvulns / hostnames\norg / country / isp]
    F --> G[Affichage enrichi\n+ CVEs Shodan]
    C --> H[search query]
    H --> I[api.search filters]
    I --> J[Résultats paginés\n+ total count]
```

---

## BreachChecker — `passpwnd.py`

```mermaid
flowchart TD
    A[check_password pwd] --> B[SHA-1 hash du mdp]
    B --> C[Préfixe 5 chars\nk-anonymity]
    C --> D[GET api.pwnedpasswords.com\nrange/PREFIX]
    D --> E{Status 200 ?}
    E -- oui --> F[Parser lignes\nSUFFIX:COUNT]
    F --> G{Suffixe\ncorrespond ?}
    G -- oui --> H[Retourner COUNT\nbreach count]
    G -- non --> I[Retourner 0\nnon compromis]
    E -- erreur --> J[Retry exponentiel\nx3 backoff]
```

---

## UrlEnum — `url_enum.py`

```mermaid
flowchart TD
    A[scan url wordlist] --> B{Wordlist\nfournie ?}
    B -- non --> C[Liste intégrée\n2 000+ chemins]
    B -- oui --> D[Charger fichier]
    C & D --> E[ThreadPoolExecutor\n40 workers]
    E --> F[_check_path url/path]
    F --> G[HEAD request\ntimeout 5s]
    G --> H{Code retour ?}
    H -- 405 --> I[GET request\nfallback]
    H -- 200/301/302/403 --> J[Résultat trouvé\nurl / status]
    H -- 404/timeout --> K[Ignoré]
    J --> L[display_results\ncolorisé par status]
```

---

## CVESearcher — `cve_search.py`

```mermaid
flowchart TD
    A[search_by_id cveId] --> B[GET nvd.nist.gov\n/rest/json/cves/2.0\n?cveId=CVE-XXXX]
    B --> C[Parser vulnerabilities]
    C --> D[Extraire CVSS v3.1\nbase score + severity]
    D --> E[Retourner CVE dict\nid / cvss / desc / refs]

    F[search_by_product keyword] --> G[GET NVD API\n?keywordSearch=...]
    G --> H[Générateur paginé\nstartIndex += 2000]
    H --> I[Yield chaque CVE\ntrier par CVSS desc]
```

---

## VulnScanner — `cve_scan.py`

```mermaid
flowchart TD
    A[analyze_target host] --> B[PortScanner.scan\nports 1-1024]
    B --> C[Filtrer ports ouverts\navec version extraite]
    C --> D[Pour chaque service\navec version]
    D --> E[CVESearcher.search_by_product\nservice version]
    E --> F[Top N CVEs\nfiltrer CVSS >= seuil]
    F --> G[Entrée vulnérabilité\nport / service / version\ncves list]
    G --> H[display_report\nrapport consolidé]
```

---

## HashCracker — `hashcracker.py`

```mermaid
flowchart TD
    A[crack hash wordlist] --> B[Détecter type\nMD5 / SHA1 / SHA256\nSHA512 / NTLM / bcrypt]
    B --> C{Mangling activé ?}
    C -- oui --> D[Générer variantes\ncapitalize / leet\n+1 / +123 / +!]
    C -- non --> E[Mots bruts]
    D & E --> F[Chunker\nN lots = CPU cores]
    F --> G[ProcessPoolExecutor\nmultiprocessing]
    G --> H[_crack_chunk\nhash candidat\ncomparaison O1]
    H --> I{Match ?}
    I -- oui --> J[Retourner plaintext]
    I -- non --> K[Lot suivant]
```

---

## WebVulnScanner — `web_vuln_scanner.py`

```mermaid
flowchart TD
    A[scan url] --> B[_discover_forms\nBeautifulSoup parser]
    A --> C[_extract_params\nGET params depuis URL]
    B & C --> D[XSSScanner.scan\nxss_scanner.py]
    B & C --> E[SQLiScanner.scan\nsqli_scanner.py]
    B & C --> F[SSTIScanner.scan\nssti_scanner.py]
    D --> G[Payloads réfléchis\nalert / onerror\nsvg / img]
    E --> H[Payloads SQLi\n' OR 1=1 / sleep\nerror-based]
    F --> I[Payloads SSTI\n{{7*7}} / {49}\n${{7*7}}]
    G & H & I --> J[Résultats consolidés\nxss / sqli / ssti lists]
```

---

## ShellSession — `shell_session.py`

```mermaid
classDiagram
    class ShellSession {
        +target : str
        +username : str
        -_ssh : paramiko.SSHClient
        -_mode : str  ssh | local

        +connect_ssh(host, user, password, key_path, port) bool
        +disconnect()
        +exec(cmd, timeout) Tuple~str,str~
        +exec_background(cmd)
        +upload(local_path, remote_path) bool
        +download(remote_path, local_path) bool
        +connected : bool
        -_exec_ssh(cmd, timeout) Tuple
        -_exec_local(cmd, timeout) Tuple
    }

    note for ShellSession "Mode local : subprocess.run shell=True\nMode SSH : paramiko exec_command"
```

---

## LocalEnumerator — `local_enum.py`

```mermaid
flowchart TD
    A[enumerate run_linpeas] --> B[_detect_os\nuname -a / ver]
    B --> C{platform ?}

    C -- linux --> D[_enum_linux]
    D --> D1[users / sudo -l\nuid=0 accounts]
    D --> D2[find SUID -perm -4000]
    D --> D3[getcap -r /\ncapabilities]
    D --> D4[crontab -l\n/etc/cron.*]
    D --> D5[ip a / ss -tlnp\nréseau]
    D --> D6[cat /etc/exports\nNFS]
    D1 & D2 & D3 & D4 & D5 & D6 --> E

    C -- windows --> F[_enum_windows]
    F --> F1[whoami /priv\nwhoami /groups]
    F --> F2[wmic service get\nservices non-quotés]
    F --> F3[schtasks /query\ntâches planifiées]
    F --> F4[reg query Run keys]
    F1 & F2 & F3 & F4 --> E

    E{run_linpeas ?} -- oui --> G[_run_linpeas\ncurl URL pipe bash]
    G --> H[_parse_linpeas\nstrip ANSI\nscorer par mots-clés]
    E -- non --> I
    H --> I[_prioritize_findings\nSUDO_NOPASSWD\nSUID_DANGEROUS\nENV_SECRET…]
    I --> J[results dict\navec priority_findings]
```

---

## PrivescEngine — `privesc.py`

```mermaid
flowchart TD
    A[analyze enum_results] --> B{platform ?}

    B -- linux --> L1[_check_sudo\nregex NOPASSWD\n→ GTFOBins]
    B -- linux --> L2[_check_suid\nsuid_files list\n→ GTFOBins 25+ binaires]
    B -- linux --> L3[_check_capabilities\ncap_setuid\ncap_dac_read_search]
    B -- linux --> L4[_check_cron\nscripts modifiables\nwildcard tar injection]
    B -- linux --> L5[_check_kernel\nversion prefix\nDirtyCOW / DirtyPipe]
    B -- linux --> L6[_check_nfs\nno_root_squash\n→ mount + SUID bash]
    B -- linux --> L7[_check_passwd_writable\nls -la /etc/passwd]
    B -- linux --> L8[_check_env_path\n:: ou :. dans $PATH]

    B -- windows --> W1[_check_windows_services\nunquoted paths]
    B -- windows --> W2[_check_windows_tokens\nSeImpersonatePrivilege\n→ PrintSpoofer]
    B -- windows --> W3[_check_windows_registry\nRun keys writeables\nicacls W]
    B -- windows --> W4[_check_windows_tasks\nexe tâches writeable]

    L1 & L2 & L3 & L4 & L5 & L6 & L7 & L8 --> S
    W1 & W2 & W3 & W4 --> S

    S[sort par sévérité\nCRITICAL HIGH MEDIUM LOW]
    S --> T[display\nvecteurs + commandes exactes]
```

---

## DataCollector — `collection.py`

```mermaid
flowchart TD
    A[collect platform] --> B[_init_loot_dir\n~/penops_loot/target_ts/]
    B --> C{platform ?}

    C -- linux --> D[_LINUX_TARGETS\n15 commandes]
    D --> D1[/etc/shadow + passwd\n+ sudoers]
    D --> D2[SSH private keys\nauthorized_keys]
    D --> D3[bash_history\nzsh_history]
    D --> D4[.env files\nwp-config.php\ndb configs]
    D --> D5[~/.aws/credentials\ngit config]

    C -- windows --> E[_WINDOWS_TARGETS\n10 commandes]
    E --> E1[SAM + SYSTEM hive\nreg save]
    E --> E2[Unattend.xml\nsysprep.xml]
    E --> E3[VNC password\nPuTTY sessions]
    E --> E4[WiFi passwords\nPS history]

    D1 & D2 & D3 & D4 & D5 --> F
    E1 & E2 & E3 & E4 --> F

    F[_save fichier.txt\npour chaque item] --> G[_extract_secrets\nregex 8 patterns\npassword= api_key=\ntoken= db_pass=…]
    G --> H[Déduplication\ntype:valeur clé unique]
    H --> I[loot dict + summary\nsecrets_summary.txt]
```

---

## PersistenceManager — `persistence.py`

```mermaid
flowchart TD
    A[Mécanisme choisi] --> B{OS ?}

    B -- Linux --> L1[add_cron\ncrontab -l pipe crontab]
    B -- Linux --> L2[add_bashrc\necho cmd >> ~/.bashrc]
    B -- Linux --> L3[add_ssh_key\n>> authorized_keys\nchmod 600]
    B -- Linux --> L4[add_systemd_service\n/etc/systemd/system/\ndaemon-reload + enable]
    B -- Linux --> L5[add_profile_d\n/etc/profile.d/update.sh]

    B -- Windows --> W1[add_registry_run\nreg add HKCU Run]
    B -- Windows --> W2[add_scheduled_task\nschtasks /create ONLOGON]
    B -- Windows --> W3[add_startup_folder\ncopy exe Startup/]

    L1 & L2 & L3 & L4 & L5 --> LOG
    W1 & W2 & W3 --> LOG

    LOG[_record\ntype / timestamp\ntarget / remove_cmd] --> FILE[cleanup_log.json\n~/penops_loot/]
    FILE --> CLEAN[cleanup_all\nlire remove_cmds\nexécuter + vider log]
```

---

## TracksCleaner — `cover_tracks.py`

```mermaid
flowchart TD
    A[clean_all platform dropped_files] --> B{platform ?}

    B -- linux --> C[_clean_linux_logs\ntruncate -s 0\nsyslog / messages\nkern.log / daemon.log]
    B -- linux --> D[_clean_auth_logs\nsed -i IP /d\nauth.log / secure]
    B -- linux --> E[_clean_wtmp_utmp\ntruncate wtmp btmp utmp]
    B -- linux --> F[_clean_bash_history\nhistory -c\nHISTFILE=/dev/null\nrm ~/.bash_history]

    B -- windows --> G[_clean_windows_logs\nwevtutil cl\nApplication Security\nSystem PowerShell]
    B -- windows --> H[_clean_powershell_history\ndel ConsoleHost_history.txt]

    A --> I[_clean_dropped_files\nshred -u -z\nou rm -f]
    A --> J[_clean_ssh_known_hosts\nssh-keygen -R target]

    C & D & E & F & G & H & I & J --> K[_record action\nok / fail / note\ntimestamp]
    K --> L[display_report\nok / fail counts]
```

---

## PenOpsReportBuilder — `pdf_report.py`

```mermaid
flowchart TD
    A[PenOpsReportBuilder\ntarget / output_path\noperator / classification] --> B[add_network_scan]
    A --> C[add_port_scan]
    A --> D[add_shodan_osint]
    A --> E[add_pass_check]
    A --> F[add_url_enum]
    A --> G[add_web_scan]
    A --> H[add_crack_res]
    A --> I[add_vuln_scan]

    B & C & D & E & F & G & H & I --> J[build]

    J --> K[SimpleDocTemplate\nA4 ReportLab]
    K --> L[_cover_canvas\nfond sombre #0D1117\ntarget / date / classification]
    K --> M[_PageDecorator\nheader cible\nfooter page N / classification]
    K --> N[_build_summary\nmétriques exécutives\nports / CVEs / vulns]
    K --> O[_build_vuln_section\ntableau 4 colonnes\nCVSS / severity / port]
    K --> P[_build_url_section\nstatus colorisé\n200=rouge 3xx=orange]
    K --> Q[_build_pass_section\nbreach count formaté]

    L & M & N & O & P & Q --> R[PDF généré\nreports/report_target_ts.pdf]
```

---

## Avertissement légal

Outil conçu pour des tests d'intrusion autorisés, des environnements de labs et la formation en cybersécurité. Toute utilisation sur des systèmes sans autorisation explicite est illégale.
