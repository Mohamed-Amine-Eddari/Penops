# PenOps v2 — Pentest Toolkit

Framework CLI modulaire couvrant l'intégralité d'un test d'intrusion : reconnaissance, audit web, exploitation, post-exploitation et rapport PDF.

> **Usage légal uniquement.** N'utilisez cet outil que sur des systèmes pour lesquels vous disposez d'une autorisation écrite explicite.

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

## NetworkScanner — `network_scanner.py`

```mermaid
flowchart TD
    A[scan cidr] --> B[Scapy ARP Request\nbroadcast sur le réseau]
    B --> C{Réponse ARP reçue ?}
    C -- oui --> D[Extraire IP + MAC]
    D --> E[socket.gethostbyaddr\nrésolution DNS inverse]
    D --> F[Lookup OUI\nvendeur du fabricant via MAC]
    E & F --> G[Hôte enrichi\nip / mac / hostname / vendor]
    G --> H[display_results\ntableau ASCII]
    C -- non --> I[Ignoré]
```

---

## PortScanner — `port_scanner.py`

```mermaid
flowchart TD
    A[scan ip range] --> B[ThreadPoolExecutor\n256 workers parallèles]
    B --> C[_scan_port\nTCP connect sur chaque port]
    C --> D{Connexion réussie ?}
    D -- oui --> E[_grab_banner\nsocket.recv 1024 bytes]
    E --> F[_parse_version\nregex sur la bannière\nextraire service + version]
    F --> G[Port entry\nport / state=open\nservice / banner / version]
    D -- refusé/timeout --> H[state=closed — ignoré]
    G & H --> I[display_results\ntableau trié par numéro de port]
```

---

## ShodanScanner — `shodan_scan.py`

```mermaid
flowchart TD
    A[authenticate] --> B{SHODAN_API_KEY\nvar env ou saisie ?}
    B --> C[shodan.Shodan client]

    C --> D[scan_ip host]
    D --> E[api.host ip\nrequête OSINT]
    E --> F[Extraire ports / vulns\nhostnames / org / country / isp]
    F --> G[Affichage enrichi\n+ CVEs indexées par Shodan]

    C --> H[search query]
    H --> I[api.search filters]
    I --> J[Résultats paginés\n+ total count]
```

---

## BreachChecker — `passpwnd.py`

```mermaid
flowchart TD
    A[check_password pwd] --> B[SHA-1 du mot de passe]
    B --> C[Préfixe 5 premiers chars\nk-anonymity : le mdp complet\nne quitte jamais la machine]
    C --> D[GET api.pwnedpasswords.com\nrange/PREFIX]
    D --> E{HTTP 200 ?}
    E -- oui --> F[Parser lignes\nSUFFIX:COUNT]
    F --> G{Suffixe correspond\nau hash local ?}
    G -- oui --> H[Retourner COUNT\nfuites connues]
    G -- non --> I[Retourner 0\nnon compromis]
    E -- erreur réseau --> J[Retry exponentiel\nx3 avec backoff]
```

---

## UrlEnum — `url_enum.py`

```mermaid
flowchart TD
    A[scan url wordlist] --> B{Wordlist fournie ?}
    B -- non --> C[Wordlist intégrée\n2 000+ chemins communs]
    B -- oui --> D[Charger depuis fichier]
    C & D --> E[ThreadPoolExecutor\n40 workers]
    E --> F[_check_path url/chemin]
    F --> G[HEAD request\ntimeout 5s]
    G --> H{Code HTTP retourné ?}
    H -- 405 Method Not Allowed --> I[GET request\nfallback automatique]
    I --> H
    H -- 200 / 301 / 302 / 403 --> J[Résultat trouvé\nurl + status_code]
    H -- 404 / timeout --> K[Ignoré]
    J --> L[display_results\ncolorisé par code HTTP]
```

---

## CVESearcher — `cve_search.py`

```mermaid
flowchart TD
    A[search_by_id cveId] --> B[GET nvd.nist.gov\n/rest/json/cves/2.0\n?cveId=CVE-XXXX]
    B --> C[Parser tableau vulnerabilities]
    C --> D[Extraire CVSS v3.1\nbaseScore + baseSeverity]
    D --> E[Retourner dict\nid / cvss / severity\ndescription / references]

    F[search_by_product keyword] --> G[GET NVD API\n?keywordSearch=mot-clé]
    G --> H[Générateur paginé\nstartIndex += 2 000 par page]
    H --> I[yield chaque CVE\ntriées par CVSS décroissant]
```

---

## VulnScanner — `cve_scan.py`

```mermaid
flowchart TD
    A[analyze_target host] --> B[PortScanner.scan\nports 1 à 1024]
    B --> C[Filtrer ports ouverts\navec version extraite par banner grab]
    C --> D[Pour chaque service\nayant une version identifiée]
    D --> E[CVESearcher.search_by_product\nservice + version]
    E --> F[Top N CVEs\nfiltrer CVSS au-dessus du seuil]
    F --> G[Entrée de vulnérabilité\nport / service / version\ncves list]
    G --> H[display_report\nrapport consolidé par port]
```

---

## HashCracker — `hashcracker.py`

```mermaid
flowchart TD
    A[crack hash wordlist] --> B[Détecter le type de hash\nMD5 / SHA-1 / SHA-256\nSHA-512 / NTLM / bcrypt\npar longueur + préfixe]
    B --> C{Mangling activé ?}
    C -- oui --> D[Générer variantes par mot\ncapitalize / leet speak\n+1 / +123 / +! / +2024]
    C -- non --> E[Utiliser les mots bruts]
    D & E --> F[Découper en N chunks\nN = nombre de CPU cores]
    F --> G[ProcessPoolExecutor\nmultiprocessing]
    G --> H[_crack_chunk\nhash chaque candidat\ncomparaison O 1 via set]
    H --> I{Hash correspond ?}
    I -- oui --> J[Retourner plaintext trouvé]
    I -- non --> K[Chunk suivant]
```

---

## WebVulnScanner — `web_vuln_scanner.py`

Orchestrateur qui instancie et enchaîne les trois sous-scanners spécialisés.

```mermaid
flowchart TD
    A[scan url] --> B[XSSScanner.scan url\nxss_scanner.py]
    A --> C[SQLiScanner.scan url\nsqli_scanner.py]
    A --> D[SSTIScanner.scan url\nssti_scanner.py]

    B --> E[xss_res\nvulnerabilities_found / status / details]
    C --> F[sqli_res\nvulnerabilities / status / details]
    D --> G[ssti_res\nvulnerabilities / status]

    E & F & G --> H[Consolidation\ntotal_vulns = somme des 3]
    H --> I[Retourner dict\ntarget / xss / sqli / ssti\ntotal_vulns]
```

---

## XSSScanner — `xss_scanner.py`

```mermaid
flowchart TD
    A[scan url] --> B[Vecteur 1\nParamètres GET]
    A --> C[Vecteur 2\nFormulaires HTML]

    B --> B1[urlparse → parse_qs\nextraire chaque paramètre]
    B1 --> B2[Pour chaque param\ninjecter chaque payload\n16 payloads : script / img\nsvg / onerror / obfuscation]
    B2 --> B3[GET avec payload injecté]
    B3 --> B4{payload dans\nresp.text ?}
    B4 -- oui → réflexion confirmée --> B5[Finding\nvector / url / param / payload]

    C --> C1[fetch_page → BeautifulSoup\nparser le HTML]
    C1 --> C2[get_all_forms\ntrouver tous les form]
    C2 --> C3[submit_form\nremplir chaque champ text\navec le payload]
    C3 --> C4{payload réfléchi\ndans la réponse ?}
    C4 -- oui --> C5[Finding\nvector / url / payload]

    B5 & C5 --> Z[Retourner\nvulnerabilities_found / status\ndetails list]
```

---

## SQLiScanner — `sqli_scanner.py`

```mermaid
flowchart TD
    A[scan url] --> P[scan_url_params\nparamètres GET]
    A --> Q[scan_forms\nformulaires HTML]

    P --> P1[urlparse → parse_qs\npour chaque paramètre GET]
    Q --> Q1[BeautifulSoup\ndécouverte des formulaires\nconstruction base_data]

    P1 & Q1 --> T1

    T1[test_error_based\ninjecter  apostrophe  guillemet\n et variantes] --> T1R{Signature DBMS\ndans la réponse ?}
    T1R -- oui → MySQL / PgSQL /\nMSSQL / Oracle /SQLite --> FOUND[Finding\nparam / type / payload\nmethod / url]
    T1R -- non --> T2

    T2[test_boolean_based\npaires vrai / faux\nAND 1=1 vs AND 1=2] --> T2R{Longueur réponse\ndifférente ?}
    T2R -- oui → injection aveugle --> FOUND
    T2R -- non --> T3

    T3[test_time_based\nSLEEP 5 / pg_sleep\nWAITFOR DELAY] --> T3R{Durée réponse\n>= 4.5s ?}
    T3R -- oui → injection temporelle --> FOUND
    T3R -- non --> CLEAN[Paramètre sain]

    FOUND --> Z[vulns_found ++\nself.details.append]
    Z --> OUT[Retourner\nvulnerabilities / status / details]
```

---

## SSTIScanner — `ssti_scanner.py`

```mermaid
flowchart TD
    A[scan url] --> B[test_url_params\nparamètres GET]
    A --> C[scan_forms\nformulaires HTML]

    B --> B1[parse_qs → chaque param]
    C --> C1[BeautifulSoup\nchaque champ de formulaire]

    B1 & C1 --> D[21 payloads par moteur\nJinja2 : 1337*2\nFreeMarker : dollar 1337*2\nSmarty / ERB / Razor / EL…]

    D --> E[Envoyer GET ou POST\navec payload injecté]
    E --> F[_is_vulnerable\nantifalse-positive]

    F --> G{2674 dans la réponse\nET payload absent ?\nle moteur a évalué\nle calcul}
    G -- oui → SSTI confirmée --> H[Finding\nmoteur probable / champ / payload]
    G -- non → réflexion simple --> I[Payload suivant]

    H --> J[vulns_found ++]
    J --> K[Retourner\nvulnerabilities / status]
```

---

## ShellSession — `shell_session.py`

```mermaid
classDiagram
    class ShellSession {
        +target   : str
        +username : str
        -_ssh  : paramiko.SSHClient
        -_mode : str  ssh | local

        +connect_ssh(host, user, password, key_path, port) bool
        +disconnect()
        +exec(cmd, timeout) Tuple~str, str~
        +exec_background(cmd)
        +upload(local_path, remote_path) bool
        +download(remote_path, local_path) bool
        +connected : bool

        -_exec_ssh(cmd, timeout) Tuple
        -_exec_local(cmd, timeout) Tuple
    }

    note for ShellSession "Mode local  : subprocess.run shell=True\nMode SSH   : paramiko exec_command\nTous les modules post-ex passent\npar exec() comme couche unique"
```

---

## ExploitEngine — `exploit.py`

```mermaid
flowchart TD
    A[analyze cve_results target\nlhost lport platform] --> B[Pour chaque port_entry\ndans la liste CVE du scan 7]
    B --> C[Pour chaque CVE\nde ce port]

    C --> D[_check_msf cve_id\nrecherche dans _MSF_MAP\n8 CVEs mappées en dur]
    D --> D1{CVE connue ?}
    D1 -- oui --> D2[Dict MSF\nmodule / options / command\nmsfconsole -q -x use...]
    D1 -- non --> D3[None]

    C --> E[_searchsploit cve_id\nsubprocess searchsploit --json]
    E --> E1{searchsploit\ndisponible ?}
    E1 -- oui --> E2[Top 5 résultats\ntitle / path / EDB-ID]
    E1 -- non --> E3[Liste vide]

    C --> F[_generate_payloads\nlhost lport platform]
    F --> F1{platform ?}
    F1 -- linux --> F2[bash / python3\nnc / curl pipe bash]
    F1 -- windows --> F3[PowerShell reverse\nTcpClient stream]

    D2 & E2 & F2 & F3 --> G[Entrée exploit\ncve_id / cvss / port\nmsf / sploit / payloads / notes]
    G --> H[Trier par CVSS décroissant]
    H --> I[display\ntableau CVE → MSF → payload]
```

**CVEs mappées nativement :**
`CVE-2021-44228` Log4Shell · `CVE-2021-41773` Apache RCE · `CVE-2017-0144` EternalBlue · `CVE-2014-6271` Shellshock · `CVE-2019-0708` BlueKeep · `CVE-2020-1472` Zerologon · `CVE-2021-3156` Baron Samedit · `CVE-2022-0847` DirtyPipe

---

## LocalEnumerator — `local_enum.py`

```mermaid
flowchart TD
    A[enumerate run_linpeas] --> B[_detect_os\nuname -a ou ver]
    B --> C{platform détecté ?}

    C -- linux --> D[_enum_linux]
    D --> D1[users / sudo -l\nuid=0 accounts]
    D --> D2[find SUID -perm -4000]
    D --> D3[getcap -r\ncapabilities]
    D --> D4[crontab -l\n/etc/cron.*]
    D --> D5[ip a / ss -tlnp\nréseau + services]
    D --> D6[cat /etc/exports\nNFS exports]
    D1 & D2 & D3 & D4 & D5 & D6 --> E

    C -- windows --> F[_enum_windows]
    F --> F1[whoami /priv\nwhoami /groups]
    F --> F2[wmic service get\nservices non-quotés]
    F --> F3[schtasks /query\ntâches planifiées]
    F --> F4[reg query Run keys]
    F1 & F2 & F3 & F4 --> E

    E{run_linpeas = True ?} -- oui --> G[_run_linpeas\ncurl LINPEAS_URL pipe bash\nexécution en mémoire]
    G --> H[_parse_linpeas\nstrip codes ANSI\nscorer chaque ligne\npar mots-clés HOT]
    H --> I
    E -- non --> I

    I[_prioritize_findings\nSUDO_NOPASSWD / SUID_DANGEROUS\nCAPABILITY / ENV_SECRET\nNFS_NO_ROOT_SQUASH]
    I --> J[results dict\nwith priority_findings list]
```

---

## PrivescEngine — `privesc.py`

```mermaid
flowchart TD
    A[analyze enum_results] --> B{platform ?}

    B -- linux --> L1[_check_sudo\nregex NOPASSWD\n→ GTFOBins lookup 25 binaires]
    B -- linux --> L2[_check_suid\nsuid_files list\n→ GTFOBins commande exacte]
    B -- linux --> L3[_check_capabilities\ncap_setuid → os.setuid 0\ncap_dac_read_search → shadow]
    B -- linux --> L4[_check_cron\nscripts cron modifiables\nwildcard injection tar]
    B -- linux --> L5[_check_kernel\nversion prefix\nDirtyCOW / overlayfs / DirtyPipe]
    B -- linux --> L6[_check_nfs\nno_root_squash\nmount + SUID bash depuis attaquant]
    B -- linux --> L7[_check_passwd_writable\nls -la /etc/passwd\najouter utilisateur root]
    B -- linux --> L8[_check_env_path\n: : ou : . dans PATH\nhijacking de binaire]

    B -- windows --> W1[_check_windows_services\nunquoted service paths\nmsfvenom exe drop]
    B -- windows --> W2[_check_windows_tokens\nSeImpersonatePrivilege\nPrintSpoofer / JuicyPotato]
    B -- windows --> W3[_check_windows_registry\nRun key vers exe writeable\nicacls W]
    B -- windows --> W4[_check_windows_tasks\nexe tâche planifiée writeable\nicacls W]

    L1 & L2 & L3 & L4 & L5 & L6 & L7 & L8 --> S
    W1 & W2 & W3 & W4 --> S

    S[Trier par sévérité\nCRITICAL → HIGH → MEDIUM → LOW]
    S --> T[display\ntype / target / detail / commande exacte]
```

---

## DataCollector — `collection.py`

```mermaid
flowchart TD
    A[collect platform] --> B[_init_loot_dir\n~/penops_loot/target_ts/\ncréer le dossier]
    B --> C{platform ?}

    C -- linux --> D[15 commandes _LINUX_TARGETS]
    D --> D1[/etc/shadow + passwd + sudoers]
    D --> D2[SSH private keys id_rsa\nauthorized_keys]
    D --> D3[bash_history + zsh_history]
    D --> D4[.env / wp-config.php\ndb configs avec password]
    D --> D5[~/.aws/credentials\n.gitconfig / ssh/config]

    C -- windows --> E[10 commandes _WINDOWS_TARGETS]
    E --> E1[reg save SAM + SYSTEM\nhives pour dump offline]
    E --> E2[Unattend.xml + sysprep.xml\nmots de passe admin setup]
    E --> E3[VNC registry password\nPuTTY sessions]
    E --> E4[netsh WiFi passwords\nPS history]

    D1 & D2 & D3 & D4 & D5 --> F
    E1 & E2 & E3 & E4 --> F

    F[_save name.txt\nécriture locale pour chaque item] --> G[_extract_secrets\n8 patterns regex\npassword= / api_key= / token=\ndb_pass= / secret= / private_key=]
    G --> H[Déduplication\ncleé = type:valeur]
    H --> I[loot dict + summary\nsecrets_summary.txt]
```

---

## PersistenceManager — `persistence.py`

```mermaid
flowchart TD
    A[Mécanisme choisi] --> B{OS cible ?}

    B -- Linux --> L1[add_cron\ncrontab -l pipe crontab -\nschedule + commande]
    B -- Linux --> L2[add_bashrc\necho cmd marker >> ~/.bashrc\nmarker = penops_persist]
    B -- Linux --> L3[add_ssh_key\nmkdir .ssh chmod 700\n>> authorized_keys chmod 600]
    B -- Linux --> L4[add_systemd_service\necho service > /etc/systemd/\ndaemon-reload + enable + start]
    B -- Linux --> L5[add_profile_d\necho script > /etc/profile.d/\nchmod +x]

    B -- Windows --> W1[add_registry_run\nreg add HKCU Run /v name /d path]
    B -- Windows --> W2[add_scheduled_task\nschtasks /create /sc ONLOGON\n/ru SYSTEM /f]
    B -- Windows --> W3[add_startup_folder\ncopy exe AppData Startup]

    L1 & L2 & L3 & L4 & L5 --> LOG
    W1 & W2 & W3 --> LOG

    LOG[_record\ntype / timestamp / target\nremove_cmd stockée] --> FILE[cleanup_log.json\n~/penops_loot/]
    FILE --> CLEAN[cleanup_all\nrelire remove_cmds\nexécuter + vider le log]
```

---

## TracksCleaner — `cover_tracks.py`

```mermaid
flowchart TD
    A[clean_all platform dropped_files] --> B{platform ?}

    B -- linux --> C[_clean_linux_logs\ntruncate -s 0 sur\nsyslog / messages\nkern.log / daemon.log\napt/history.log]
    B -- linux --> D[_clean_auth_logs\nsed -i slash IP slash d\nsur auth.log + secure\nsupprime lignes avec notre IP]
    B -- linux --> E[_clean_wtmp_utmp\ntruncate wtmp btmp utmp\nsupprime last / who / w]
    B -- linux --> F[_clean_bash_history\nhistory -c\nHISTSIZE=0\nHISTFILE=/dev/null\nunset HISTFILE\nrm ~/.bash_history]

    B -- windows --> G[_clean_windows_logs\nwevtutil cl sur\nApplication / Security\nSystem / Setup / PowerShell]
    B -- windows --> H[_clean_powershell_history\ndel ConsoleHost_history.txt]

    A --> I[_clean_dropped_files\nshred -u -z path\nou rm -f si shred absent]
    A --> J[_clean_ssh_known_hosts\nssh-keygen -R target\nsupprime entrée locale]

    C & D & E & F & G & H & I & J --> K[_record\naction / ok / note / timestamp]
    K --> L[display_report\ncompte ok slash fail]
```

---

## UsageTracker — `usage_tracker.py`

```mermaid
flowchart TD
    A[UsageTracker __init__] --> B[_load\nlire usage_log.json\ndepuis logs/]

    C[tracker.start tool target] --> D[Créer entry dict\nid / timestamp / tool\ntarget / status=running]
    D --> E[Ajouter à self._log\n_save vers JSON]
    E --> F[Retourner UsageContext\navec _t_start = time.monotonic]

    F --> G[... exécution du module ...]

    G --> H[ctx.finish status summary]
    H --> I[duration = monotonic - t_start]
    I --> J[_update_entry\nrécupérer par id\nécrire status / duration / summary]
    J --> K[_save\njson.dump indented]

    L[display_history last_n] --> M[reversed self._log\nN dernières entrées\ntableau id/date/outil/cible/statut/durée]
    N[display_stats] --> O[Agrégation par tool\nsuccess / error / interrupted / total\nTop 10 cibles par fréquence]
```

---

## PenOpsReportBuilder — `pdf_report.py`

```mermaid
flowchart TD
    A[PenOpsReportBuilder\ntarget / output_path\noperator / classification] --> B[Setters de données\nadd_network_scan\nadd_port_scan\nadd_shodan_osint\nadd_pass_check\nadd_url_enum\nadd_web_scan\nadd_crack_res\nadd_vuln_scan\nadd_postex_exploit\nadd_postex_privesc\nadd_postex_collect]

    B --> C[build]
    C --> D[SimpleDocTemplate A4\nReportLab Platypus]

    D --> E[_cover_canvas\nfond sombre 0D1117\nbande accent 00D4FF\nclassification + opérateur]
    D --> F[_PageDecorator.on_page\nheader : PenOps + cible\nfooter : page N + classification]

    D --> G[_build_summary\nmétriques clés\nports / CVEs critiques\nfailles web / exploits MSF\nvecteurs privesc / secrets]

    D --> H[Sections conditionnelles\nrendues si données présentes]
    H --> H1[_build_network_section]
    H --> H2[_build_shodan_section]
    H --> H3[_build_port_section]
    H --> H4[_build_vuln_section\nCVSS colorisé CRITIQUE ÉLEVÉ]
    H --> H5[_build_web_section\nXSS / SQLi / SSTI]
    H --> H6[_build_url_section\nstatus HTTP colorisé]
    H --> H7[_build_pass_section\nHIBP breach count]
    H --> H8[_build_crack_section\nhash + plaintext]
    H --> H9[_build_exploit_section\nCVE → MSF + payload]
    H --> H10[_build_privesc_section\nvecteurs triés sévérité]
    H --> H11[_build_collect_section\ncatégories + secrets regex]

    E & F & G & H1 & H2 & H3 & H4 & H5 & H6 & H7 & H8 & H9 & H10 & H11 --> Z[PDF généré\nreports/report_target_ts.pdf]
```

---

## Avertissement légal

Outil conçu pour des tests d'intrusion autorisés, des environnements de labs et la formation en cybersécurité. Toute utilisation sur des systèmes sans autorisation explicite est illégale.
