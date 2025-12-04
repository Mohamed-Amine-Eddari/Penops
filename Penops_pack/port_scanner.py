

"""
Module: port_scanner.py
Description: Scanne les ports ouverts sur une cible donnée en utilisant le multi-threading.
             Fait partie du framework Penops.
Auteur: TonNom
Version: 1.0
"""

import sys
import os
import socket
import concurrent.futures
from datetime import datetime

# --- IMPORTATION UNIVERSELLE (Logique robuste) ---
# Cette méthode permet de trouver tool_style.py peu importe le nom du dossier
try:
    current_folder = os.path.dirname(os.path.abspath(__file__))
    if current_folder not in sys.path:
        sys.path.append(current_folder)
    from tool_style import ToolStyle
except ImportError as e:
    print(f"\n[!] Erreur Critique : Impossible d'importer 'tool_style.py'")
    sys.exit(1)

class PortScanner:
    """
    Classe responsable du scan de ports TCP.
    """

    def __init__(self):
        self.style = ToolStyle()
        # Timeout très court (0.5s) pour accélérer le scan des ports fermés
        self.socket_timeout = 0.5

    def scan_port(self, ip, port):
        """
        Tente de se connecter à un port spécifique.
        Retourne un dictionnaire {port, service} si ouvert, sinon None.
        """
        try:
            # Création du socket TCP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.socket_timeout)
            
            # Tentative de connexion (0 = succès)
            result = sock.connect_ex((ip, port))
            sock.close()
            
            if result == 0:
                try:
                    # Récupération du nom du service (ex: 80 -> http)
                    service_name = socket.getservbyport(port)
                except:
                    service_name = "Inconnu"
                
                return {"port": port, "service": service_name}
            else:
                return None
                
        except socket.error:
            return None

    def scan(self, target_ip, ports_list):
        """
        Lance le scan sur une liste de ports en utilisant des threads.
        """
        self.style.notify_info(f"Démarrage du scan de ports sur {target_ip}...")
        self.style.notify_info(f"Ports à scanner : {len(ports_list)} (Mode Multi-thread)")
        
        open_ports = []
        start_time = datetime.now()

        # ThreadPoolExecutor permet de lancer plusieurs scans en parallèle (ici 100 threads)
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            # On prépare les tâches
            futures = {executor.submit(self.scan_port, target_ip, port): port for port in ports_list}
            
            # On récupère les résultats au fur et à mesure
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)
                    # Affichage immédiat pour ne pas faire attendre l'utilisateur
                    print(f"   -> Port {result['port']} ouvert ({result['service']})")

        end_time = datetime.now()
        duration = end_time - start_time
        print(f"\nScan terminé en {duration}.")
        
        # On trie les ports par numéro croissant pour l'affichage final
        open_ports.sort(key=lambda x: x['port'])
        return open_ports

    def display_results(self, open_ports):
        """
        Affiche les résultats formatés.
        """
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert trouvé.")
            return

        print("\n")
        print("PORT\t\tSERVICE\t\tSTATUS")
        print("-----------------------------------------")
        
        for p in open_ports:
            msg = f"{p['port']}\t\t{p['service']}\t\tOUVERT"
            self.style.notify_success(msg)
        print("\n")

# --- Zone de Test ---
if __name__ == "__main__":
    try:
        scanner = PortScanner()
        print("\n--- TEST : Port Scanner (Penops) ---")
        
        # Demande de l'IP
        target_ip = input("Entrez une IP cible (ex: 127.0.0.1 ou scanme.nmap.org) > ")
        
        if target_ip:
            # Scan des 1024 premiers ports (ports bien connus)
            # range(1, 1025) va de 1 à 1024 inclus
            common_ports = range(1, 1025)
            
            found_ports = scanner.scan(target_ip, common_ports)
            scanner.display_results(found_ports)
        else:
            scanner.style.notify_error("Aucune IP fournie.")
            
    except KeyboardInterrupt:
        print("\n[!] Scan interrompu par l'utilisateur.")