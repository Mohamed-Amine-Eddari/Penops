"""
Module: cve_scan.py
Description: Module "Chef d'orchestre" (Orchestrator) du framework Penops.
             Son rôle est de coordonner les autres outils :
             1. Il lance PortScanner pour cartographier les portes ouvertes.
             2. Il nettoie les noms des services trouvés.
             3. Il lance CVESearcher pour trouver les failles associées.
             4. Il compile un rapport final lisible.
Auteur: MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys
import os
import time
from tool_style import ToolStyle      # Pour l'affichage (couleurs, bannières)
from port_scanner import PortScanner  # L'expert en réseau (trouve les ports)
from cve_search import CVESearcher    # L'expert en vulnérabilités (interroge l'API)

class VulnScanner:
    """
    Classe principale d'orchestration.
    Elle centralise l'intelligence de l'outil en reliant le réseau à la base de connaissances (CVE).
    """

    def __init__(self):
        # On initialise (prépare) les outils dont on aura besoin
        self.style = ToolStyle()
        self.port_scanner = PortScanner()
        self.cve_searcher = CVESearcher()

    def _clean_service_name(self, service_name):
        """
        [Fonction Utilitaire]
        Nettoie le nom d'un service pour optimiser la recherche de failles.
        
        Pourquoi ?
        Si le scanneur trouve "Apache httpd 2.4.49 (Ubuntu)", chercher cette phrase exacte
        dans la base CVE risque de donner 0 résultat car c'est trop précis.
        Cette fonction le transforme en "Apache 2.4" pour maximiser les résultats.
        """
        # Si le service est inconnu, inutile de traiter
        if not service_name or service_name == "Inconnu":
            return None
            
        # Si le nom est déjà court (ex: "ssh", "ftp"), on le garde tel quel
        if len(service_name.split()) == 1:
            return service_name
            
        # Sinon, on garde uniquement les 2 premiers mots (Heuristique simple)
        words = service_name.split()
        return " ".join(words[:2])

    def analyze_target(self, target_ip):
        """
        [Cœur du Programme]
        Exécute la séquence complète d'analyse sur une cible.
        Retourne : Une liste (rapport) contenant les ports, services et failles trouvées.
        """
        self.style.notify_info(f"Démarrage de l'analyse complète sur {target_ip}...")
        
        # --- ÉTAPE 1 : RECONNAISSANCE (Scan de ports) ---
        self.style.notify_info("étape 1/2 : Scan des ports (1-1024)...")
        
        # On définit la plage de ports à scanner (ici les plus courants)
        ports_to_scan = range(1, 1025)
        # On délègue le travail difficile au module PortScanner
        open_ports = self.port_scanner.scan(target_ip, ports_to_scan)
        
        # Si aucun port n'est ouvert, on arrête tout ici pour gagner du temps
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert trouvé. Analyse CVE annulée.")
            return []

        self.style.notify_success(f"{len(open_ports)} port(s) ouvert(s) trouvé(s).")
        
        # --- ÉTAPE 2 : INTELLIGENCE (Recherche de CVE) ---
        self.style.notify_info("étape 2/2 : Recherche de vulnérabilités (CVE)...")
        
        vuln_report = [] # Liste qui contiendra notre rapport final

        # On boucle sur chaque port ouvert trouvé
        for port_info in open_ports:
            port = port_info['port']
            service_raw = port_info['service'] # Nom brut (ex: "vsftpd 2.3.4")
            
            # Nettoyage du nom pour la recherche (ex: "vsftpd 2.3")
            search_term = self._clean_service_name(service_raw)
            
            cves_found = []
            if search_term and search_term != "Inconnu":
                print(f"   -> Analyse du service sur le port {port} ('{search_term}')...")
                # On interroge l'API via le module CVESearcher
                cves_found = self.cve_searcher.search_by_product(search_term)
            else:
                print(f"   -> Port {port} : Service générique ou inconnu, ignoré.")

            # On compile les infos dans un dictionnaire propre
            entry = {
                "port": port,
                "service": service_raw,
                "search_term": search_term,
                "cves": cves_found # La liste brute des failles renvoyée par l'API
            }
            vuln_report.append(entry)
            
            # IMPORTANT : Petite pause (0.5s) pour éviter d'être banni par l'API (Rate Limiting)
            time.sleep(0.5)

        return vuln_report

    def display_report(self, report):
        """
        Affiche le rapport final de manière lisible pour l'humain.
        Met en évidence les dangers critiques.
        """
        print("\n" + "="*60)
        print(" RAPPORT D'ANALYSE DE VULNÉRABILITÉS")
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
                    try:
                        # Conversion sécurisée du score en nombre
                        score = float(cve.get('cvss', 0))
                    except:
                        score = 0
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
                    cvss = cve.get('cvss', 'N/A')
                    summary = cve.get('summary', '')[:100] + "..." # On coupe la description si trop longue
                    print(f"   - {cve_id} (CVSS: {cvss}) : {summary}")
        
        print("\n" + "="*60 + "\n")

# --- Zone de Test (Point d'entrée) ---
if __name__ == "__main__":
    try:
        scanner = VulnScanner()
        print("\n--- TEST : Scanner de Vulnérabilités Automatisé (Penops) ---")
        
        target_ip = input("Entrez l'IP cible à analyser : ").strip()
        
        if target_ip:
            print("\n[!] L'analyse prend du temps (Scan ports + Requêtes API multiples).")
            input("Appuyez sur ENTRÉE pour commencer...")
            
            # 1. Lancement de l'analyse
            report = scanner.analyze_target(target_ip)
            # 2. Affichage des résultats
            scanner.display_report(report)
        else:
            scanner.style.notify_error("IP manquante.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")