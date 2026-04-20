"""
Module: cve_scan.py
Description: Module "Chef d'orchestre" (Orchestrator) du framework Penops.
             Son rôle est de coordonner les autres outils :
             1. Il lance PortScanner pour cartographier les portes ouvertes.
             2. Il interroge CVESearcher pour trouver les failles associées via les bannières.
             3. Il compile un rapport final lisible.
"""

import sys
import os
import time
import socket  # Importation de la bibliothèque standard pour la résolution DNS (Hostname -> IP)
from tool_style import ToolStyle      # Pour l'affichage stylisé (couleurs, notifications)
from port_scanner import PortScanner  # Le module gérant le scan réseau (Scapy/TCP)
from cve_search import CVESearcher    # Le moteur de recherche NVD v2 (API NIST)

class VulnScanner:
    """
    Classe "Orchestrateur" de Penops.
    Sa mission est de faire le lien entre la reconnaissance réseau (PortScanner)
    et la base de connaissances des vulnérabilités (CVESearcher).
    """

    def __init__(self, api_key=None):
        """
        Initialisation de l'outil.
        Prépare les instances des sous-modules et le style visuel.
        """
        self.style = ToolStyle()
        self.port_scanner = PortScanner()
        # On passe la clé API optionnelle au moteur de recherche
        self.cve_searcher = CVESearcher(api_key=api_key)

    def resolve_target(self, target):
        """
        [NOUVELLE MÉTHODE] : Nettoyage et Résolution DNS.
        Permet à l'utilisateur de saisir 'http://site.com/' ou 'site.com' 
        et de le transformer en adresse IP exploitable par les outils de scan.
        """
        # --- ÉTAPE A : NETTOYAGE DE LA CHAÎNE ---
        # On retire les protocoles Web classiques si présents
        target = target.replace("http://", "").replace("https://", "")
        # On retire le slash final s'il existe (ex: 'site.com/' -> 'site.com')
        target = target.rstrip("/")
        # On retire les éventuels espaces parasites
        target = target.strip()
        # Si l'utilisateur n'a rien saisi après nettoyage, on s'arrête
        if not target:
            return None

        # --- ÉTAPE A.2 : ISOLATION DU HOSTNAME ---
        # gethostbyname() n'accepte pas les ports ni les chemins.
        # On coupe sur ':' (port) et '/' (chemin) pour isoler le hostname pur.
        # ex: "pentest-ground.com:7001/console" → "pentest-ground.com"
        hostname = target.split(':')[0].split('/')[0]

        # --- ÉTAPE B : RÉSOLUTION DNS ---
        try:
            # socket.gethostbyname() interroge les serveurs DNS pour trouver l'IP
            # Si 'target' est déjà une IP, il la renvoie telle quelle sans erreur.
            ip = socket.gethostbyname(hostname)
            # Si le nom résolu est différent de la saisie, on informe l'utilisateur
            if ip != hostname:
                self.style.notify_info(f"Résolution DNS effectuée : {hostname} -> {ip}")
            return ip
        except socket.gaierror:
            # Erreur levée si le domaine n'existe pas ou s'il n'y a pas d'internet
            self.style.notify_error(f"Impossible de résoudre le domaine : '{hostname}'")
            return None
        except Exception as e:
            self.style.notify_error(f"Erreur imprévue lors de la résolution DNS : {e}")
            return None

    def analyze_target(self, target_input):
        """
        [CŒUR DU PROGRAMME] : Cycle complet d'analyse de vulnérabilité.
        Prend une saisie utilisateur brute, la nettoie, scanne les ports, 
        identifie les services et cherche les failles de sécurité.
        """
        # --- ÉTAPE 0 : PRÉPARATION ET RÉSOLUTION ---
        # Avant de scanner, on transforme le hostname (ex: vulnweb.com) en IP (ex: 44.228.x.x)
        target_ip = self.resolve_target(target_input)
        
        # Si la résolution a échoué (domaine invalide), on annule tout le scan
        if not target_ip:
            self.style.notify_error("Annulation du scan : cible invalide.")
            return []

        self.style.notify_info(f"Démarrage de l'analyse complète sur {target_ip}...")
        
        # --- ÉTAPE 1 : RECONNAISSANCE RÉSEAU ---
        self.style.notify_info("Étape 1/2 : Cartographie des ports ouverts (1-1024)...")
        
        # Définition de la plage de ports (ici les 1024 premiers ports système)
        ports_to_scan = range(1, 1025)
        
        # Appel au module PortScanner pour détecter les portes d'entrée ouvertes
        open_ports = self.port_scanner.scan(target_ip, ports_to_scan)
        
        # Sécurité : Si aucun port n'est ouvert, inutile de perdre du temps avec l'API NVD
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert n'a été détecté. Analyse terminée.")
            return []

        self.style.notify_success(f"Succès : {len(open_ports)} port(s) ouvert(s) identifié(s).")
        
        # --- ÉTAPE 2 : INTELLIGENCE (ANALYSE CVE) ---
        self.style.notify_info("Étape 2/2 : Recherche des failles dans la base NVD du NIST...")
        
        vuln_report = [] # Contiendra les résultats compilés (Port + Service + CVE)

        # On parcourt chaque port détecté pour analyser son service
        for port_info in open_ports:
            port = port_info['port']
            # service_raw contient la "bannière" (ex: "Apache/2.4.49 (Ubuntu)")
            service_raw = port_info['service'] 
            
            cves_found = []

            # On délègue entièrement à CVESearcher — il gère le nettoyage,
            # le filtrage des bannières inexploitables, et la requête NVD.
            if service_raw:
                print(f"   [*] Analyse du service sur le port {port} ('{service_raw}')...")
                cves_found = self.cve_searcher.search_from_banner(service_raw)
                if not cves_found:
                    print(f"   [!] Port {port} : bannière non exploitable ou aucune CVE trouvée.")
            else:
                print(f"   [!] Port {port} : bannière vide, ignoré.")

            # On regroupe toutes les informations dans une structure de données propre
            entry = {
                "port": port,
                "service": service_raw,
                "cves": cves_found
            }
            vuln_report.append(entry)

            # NOTE : Le rate-limiting (pause de 6s) est exécuté PAR CVESearcher._make_request()
            # On ne rajoute donc pas de time.sleep() ici pour ne pas ralentir inutilement.

        return vuln_report

    def display_report(self, report):
        """
        Affiche le rapport final de manière lisible pour l'humain.
        Met en évidence les dangers critiques.
        """
        print("\n" + "="*60)
        print(" RAPPORT D'ANALYSE DE VULNÉRABILITÉS (NVD v2)")
        print("="*60)
        
        if not report:
            print("Rien à signaler.")
            return

        for item in report:
            port = item['port']
            service = item['service']
            cves = item['cves']
            
            print(f"\n[PORT {port}] Service : {service}")
            
            if not cves:
                self.style.notify_success("R.A.S : Aucune CVE connue trouvée pour ce service.")
            else:
                # Analyse de gravité : On compte les failles critiques (Score >= 9.0)
                critical_count = 0
                for cve in cves:
                    score = self.cve_searcher.get_cvss_score(cve)
                    if score >= 9.0:
                        critical_count += 1
                
                # Code couleur : ROUGE si critique, JAUNE si avertissement
                if critical_count > 0:
                    self.style.notify_error(f"ATTENTION : {len(cves)} vulnérabilités trouvées dont {critical_count} CRITIQUES !")
                else:
                    self.style.notify_warning(f"Vulnérabilités potentielles trouvées : {len(cves)}")
                
                # Affichage limité aux 3 premières failles pour ne pas inonder l'écran
                print("   Détails (Top 3) :")
                for cve in cves[:3]:
                    cve_id = cve.get('id')
                    cvss = self.cve_searcher.get_cvss_score(cve)
                    summary = self.cve_searcher.get_summary(cve)[:100] + "..."
                    print(f"   - {cve_id} (CVSS: {cvss}) : {summary}")
        
        print("\n" + "="*60 + "\n")

# --- Zone de Test (Point d'entrée) ---
if __name__ == "__main__":
    try:
        # On peut passer None ou une clé API ici
        scanner = VulnScanner(api_key=None)
        print("\n--- TEST : Scanner de Vulnérabilités Automatisé (Penops) ---")
        
        target_ip = input("Entrez l'IP cible à analyser : ").strip()
        
        if target_ip:
            print(f"\n[!] Note : Sans clé API NVD, une pause de 6s est effectuée entre chaque service.")
            input("Appuyez sur ENTRÉE pour commencer...")
            
            # 1. Lancement de l'analyse
            report = scanner.analyze_target(target_ip)
            # 2. Affichage des résultats
            scanner.display_report(report)
        else:
            scanner.style.notify_error("IP manquante.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")