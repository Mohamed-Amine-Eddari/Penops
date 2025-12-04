
"""
Module: cve_scan.py
Description: Module d'intégration (Chef d'orchestre).
             1. Scanne les ports (via PortScanner)
             2. Identifie les services
             3. Cherche les vulnérabilités connues (via CVESearcher)
             Fait partie du framework Penops.
Auteur: TonNom
Version: 1.0
"""

import sys
import os
import time

# --- IMPORTATION UNIVERSELLE (CRITIQUE) ---
# Permet d'importer les modules voisins (port_scanner, cve_search, tool_style)
# quel que soit le nom du dossier parent ou l'endroit d'où le script est lancé.
try:
    current_folder = os.path.dirname(os.path.abspath(__file__))
    if current_folder not in sys.path:
        sys.path.append(current_folder)
        
    # Importation des modules créés précédemment
    from tool_style import ToolStyle
    from port_scanner import PortScanner
    from cve_search import CVESearcher
    
except ImportError as e:
    print(f"\n[!] Erreur Critique : Impossible d'importer les modules nécessaires.")
    print(f"Détail : {e}")
    print("Vérifiez que 'tool_style.py', 'port_scanner.py' et 'cve_search.py' sont dans le même dossier.")
    sys.exit(1)

class VulnScanner:
    """
    Classe principale d'orchestration pour l'analyse de vulnérabilités.
    """

    def __init__(self):
        # Initialisation des composants
        self.style = ToolStyle()
        self.port_scanner = PortScanner()
        self.cve_searcher = CVESearcher()

    def _clean_service_name(self, service_name):
        """
        Méthode interne pour nettoyer le nom du service avant la recherche.
        Ex: "Apache httpd 2.4.49" -> "Apache 2.4" (Approximation pour la recherche)
        """
        if not service_name or service_name == "Inconnu":
            return None
            
        # Si le nom est simple (ex: "ssh", "ftp"), on le garde tel quel
        if len(service_name.split()) == 1:
            return service_name
            
        # Sinon, on prend les 2 premiers mots pour avoir un mot-clé pertinent
        # Ceci est une heuristique simple pour l'exemple
        words = service_name.split()
        return " ".join(words[:2])

    def analyze_target(self, target_ip):
        """
        Exécute le processus complet : Scan -> Identification -> Recherche CVE.
        """
        self.style.notify_info(f"Démarrage de l'analyse complète sur {target_ip}...")
        self.style.notify_info("étape 1/2 : Scan des ports (1-1024)...")
        
        # 1. Scan des ports
        # On scanne les ports communs (1 à 1024)
        ports_to_scan = range(1, 1025)
        open_ports = self.port_scanner.scan(target_ip, ports_to_scan)
        
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert trouvé. Analyse CVE annulée.")
            return []

        self.style.notify_success(f"{len(open_ports)} port(s) ouvert(s) trouvé(s).")
        self.style.notify_info("étape 2/2 : Recherche de vulnérabilités (CVE)...")
        
        vuln_report = []

        # 2. Analyse de chaque service
        for port_info in open_ports:
            port = port_info['port']
            service_raw = port_info['service']
            
            # Nettoyage du nom pour la recherche
            search_term = self._clean_service_name(service_raw)
            
            cves_found = []
            if search_term and search_term != "Inconnu":
                print(f"   -> Analyse du service sur le port {port} ('{search_term}')...")
                # 3. Recherche CVE
                # On récupère les vulnérabilités via l'API
                cves_found = self.cve_searcher.search_by_product(search_term)
            else:
                print(f"   -> Port {port} : Service inconnu ou générique, recherche ignorée.")

            # Ajout au rapport
            entry = {
                "port": port,
                "service": service_raw,
                "search_term": search_term,
                "cves": cves_found
            }
            vuln_report.append(entry)
            
            # Petite pause pour ne pas spammer l'API trop violemment
            time.sleep(0.5)

        return vuln_report

    def display_report(self, report):
        """
        Affiche le rapport final d'analyse.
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
                self.style.notify_success("Aucune CVE connue trouvée pour ce service (ou recherche impossible).")
            else:
                # Calcul du nombre de critiques
                critical_count = 0
                for cve in cves:
                    try:
                        score = float(cve.get('cvss', 0))
                    except:
                        score = 0
                    if score >= 9.0:
                        critical_count += 1
                
                if critical_count > 0:
                    self.style.notify_error(f"ATTENTION : {len(cves)} vulnérabilités trouvées dont {critical_count} CRITIQUES !")
                else:
                    self.style.notify_warning(f"Vulnérabilités potentielles trouvées : {len(cves)}")
                
                # Affichage détaillé des 3 premières CVE pour ne pas inonder l'écran
                print("   Détails (Top 3) :")
                for cve in cves[:3]:
                    cve_id = cve.get('id')
                    cvss = cve.get('cvss', 'N/A')
                    summary = cve.get('summary', '')[:100] + "..." # Tronque la description
                    print(f"   - {cve_id} (CVSS: {cvss}) : {summary}")
        
        print("\n" + "="*60 + "\n")

# --- Zone de Test ---
if __name__ == "__main__":
    try:
        scanner = VulnScanner()
        print("\n--- TEST : Scanner de Vulnérabilités Automatisé (Penops) ---")
        print("Note : Ce script combine PortScanner et CVESearcher.")
        
        target_ip = input("Entrez l'IP cible à analyser : ").strip()
        
        if target_ip:
            print("\n[!] L'analyse peut prendre du temps selon votre connexion et le nombre de ports.")
            input("Appuyez sur ENTRÉE pour commencer...")
            
            report = scanner.analyze_target(target_ip)
            scanner.display_report(report)
        else:
            scanner.style.notify_error("IP manquante.")
            
    except KeyboardInterrupt:
        print("\n[!] Arrêt par l'utilisateur.")