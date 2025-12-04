"""
Module: port_scanner.py
Description: Scanneur de ports TCP ultra-rapide utilisant le Multi-threading.
             Au lieu de tester les ports un par un (ce qui prendrait des heures),
             ce script lance 100 "ouvriers" (threads) en parallèle pour tester 
             les connexions simultanément.
             
Auteur:  MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""

import sys
import os
import socket               # La base de la communication réseau (création de connexions)
import concurrent.futures   # Pour gérer le Multi-threading (tâches parallèles)
from datetime import datetime # Pour chronométrer la durée du scan
from tool_style import ToolStyle

class PortScanner:
    """
    Classe responsable du scan de ports.
    Elle simule une connexion TCP classique (Handshake SYN) pour voir si un port répond.
    """

    def __init__(self):
        self.style = ToolStyle()
        # --- RÉGLAGE CRITIQUE : LE TIMEOUT ---
        # 0.5 seconde. C'est le temps maximum qu'on attend pour une réponse.
        # Si le port ne répond pas en 0.5s, on considère qu'il est fermé ou filtré.
        # Plus ce chiffre est bas, plus le scan est rapide, mais on risque de rater des ports si le réseau est lent.
        self.socket_timeout = 0.5

    def scan_port(self, ip, port):
        """
        [Unité de travail]
        Tente de se connecter à un SEUL port.
        Cette fonction sera exécutée des centaines de fois par les threads.
        """
        try:
            # 1. Création du point de connexion (Socket)
            # AF_INET     = On utilise IPv4 (ex: 192.168.1.1)
            # SOCK_STREAM = On utilise le protocole TCP (fiable, connecté)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            # On applique notre limite de temps (0.5s)
            sock.settimeout(self.socket_timeout)
            
            # 2. Tentative de connexion
            # connect_ex() est mieux que connect() ici car elle ne plante pas le script
            # si ça échoue. Elle renvoie juste un code d'erreur.
            # 0 = Succès (Port Ouvert)
            # Autre chose = Échec (Fermé/Filtré)
            result = sock.connect_ex((ip, port))
            
            # On ferme tout de suite la connexion pour être poli et ne pas saturer le serveur
            sock.close()
            
            if result == 0:
                # 3. Le port est ouvert ! On essaie de deviner le service.
                try:
                    # getservbyport(80) renvoie "http", getservbyport(22) renvoie "ssh", etc.
                    service_name = socket.getservbyport(port)
                except:
                    # Si le port n'est pas standard (ex: port 12345), on ne connaît pas le nom.
                    service_name = "Inconnu"
                
                # On renvoie les infos positives
                return {"port": port, "service": service_name}
            else:
                # Port fermé, on ne renvoie rien d'intéressant
                return None
                
        except socket.error:
            # En cas de gros problème réseau (câble débranché, etc.)
            return None

    def scan(self, target_ip, ports_list):
        """
        [Chef d'orchestre]
        Distribue le travail de scan à plusieurs threads pour aller vite.
        """
        self.style.notify_info(f"Démarrage du scan de ports sur {target_ip}...")
        self.style.notify_info(f"Ports à scanner : {len(ports_list)} (Mode Multi-thread)")
        
        open_ports = []
        start_time = datetime.now() # Top départ du chrono

        # --- MAGIE DU MULTI-THREADING ---
        # ThreadPoolExecutor crée un "pool" (une équipe) de 100 threads.
        # Cela signifie qu'on scanne 100 ports SIMULTANÉMENT.
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            
            # 1. On soumet toutes les tâches (futures) à l'executor.
            # C'est comme donner 1000 lettres à poster à 100 facteurs.
            futures = {executor.submit(self.scan_port, target_ip, port): port for port in ports_list}
            
            # 2. On attend les résultats au fur et à mesure qu'ils arrivent (as_completed)
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    # Si un port est ouvert, on l'ajoute à la liste
                    open_ports.append(result)
                    # Feedback immédiat pour l'utilisateur (c'est satisfaisant de voir les ports apparaître)
                    print(f"   -> Port {result['port']} ouvert ({result['service']})")

        end_time = datetime.now() # Fin du chrono
        duration = end_time - start_time
        print(f"\nScan terminé en {duration}.")
        
        # 3. Tri final : On remet les ports dans l'ordre (ex: 21, 22, 80...)
        # Car avec le multi-threading, le port 80 peut répondre avant le port 21 !
        open_ports.sort(key=lambda x: x['port'])
        return open_ports

    def display_results(self, open_ports):
        """
        Affiche le tableau final propre.
        """
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert trouvé.")
            return

        print("\n")
        print("PORT\t\tSERVICE\t\tSTATUS")
        print("-----------------------------------------")
        
        for p in open_ports:
            # f-string pour un formatage propre avec tabulations (\t)
            msg = f"{p['port']}\t\t{p['service']}\t\tOUVERT"
            self.style.notify_success(msg)
        print("\n")

# --- Zone de Test (Exécuté si lancé directement) ---
if __name__ == "__main__":
    try:
        scanner = PortScanner()
        print("\n--- TEST : Port Scanner (Penops) ---")
        
        # Demande de l'IP
        target_ip = input("Entrez une IP cible (ex: 127.0.0.1 ou scanme.nmap.org) > ")
        
        if target_ip:
            # On définit la plage de ports à scanner
            # range(1, 1025) génère les nombres de 1 à 1024
            common_ports = range(1, 1025)
            
            # Lancement du scan
            found_ports = scanner.scan(target_ip, common_ports)
            scanner.display_results(found_ports)
        else:
            scanner.style.notify_error("Aucune IP fournie.")
            
    except KeyboardInterrupt:
        print("\n[!] Scan interrompu par l'utilisateur.")