"""
Module: network_scanner.py
Description: Module de découverte réseau utilisant le protocole ARP.
             Il permet de voir quelles machines sont connectées au même réseau que nous.
             
             Principe technique :
             1. On crée un paquet ARP qui demande "Qui possède l'IP X.X.X.X ?".
             2. On l'envoie à tout le monde (Broadcast).
             3. La machine concernée répond avec son adresse MAC.
             
Auteur: MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""
import sys
import os
import scapy.all as scapy # La librairie suisse-couteau pour le réseau
from tool_style import ToolStyle

class NetworkScanner:
    """
    Classe chargée de la cartographie du réseau local (LAN).
    """
    def __init__(self):
        self.style = ToolStyle()

    def scan(self, ip):
        """
        Envoie des requêtes ARP pour découvrir les machines actives.
        
        Args:
            ip (str): La plage IP à scanner (ex: "192.168.1.1/24").
        
        Returns:
            list: Une liste de dictionnaires [{'ip': '...', 'mac': '...'}, ...].
        """
        self.style.notify_info(f"Démarrage du scan ARP sur la cible : {ip} ...")
        try:
            # --- ÉTAPE 1 : CRÉATION DU PAQUET ---
            # On crée une requête ARP. 'pdst' signifie 'Protocol Destination' (l'IP cible).
            arp_request = scapy.ARP(pdst=ip)
            
            # On crée une trame Ethernet de diffusion (Broadcast).
            # "ff:ff:ff:ff:ff:ff" est l'adresse MAC universelle signifiant "à tout le monde".
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            
            # On combine les deux couches : Ethernet transporte ARP.
            # Le slash '/' est un opérateur spécial de Scapy pour empiler les couches réseau.
            arp_request_broadcast = broadcast / arp_request
            
            # --- ÉTAPE 2 : ENVOI ET RÉCEPTION ---
            # srp() = Send and Receive Packets (au niveau couche 2 - Ethernet).
            # timeout=1 : On attend 1 seconde max pour la réponse.
            # verbose=False : Pour ne pas polluer l'écran avec le baratin de Scapy.
            # [0] : On garde seulement la liste des réponses reçues (answered_list).
            answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
            
            # --- ÉTAPE 3 : ANALYSE DES RÉPONSES ---
            clients_list = []
            
            # answered_list contient des paires (paquet_envoyé, paquet_reçu).
            # On s'intéresse à 'element[1]', qui est le paquet reçu (la réponse).
            for element in answered_list:
                # psrc = Protocol Source (IP de l'émetteur)
                # hwsrc = Hardware Source (Adresse MAC de l'émetteur)
                client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
                clients_list.append(client_dict)
                
            return clients_list

        except PermissionError:
            # Scapy a besoin d'accéder directement à la carte réseau, ce qui exige les droits root.
            self.style.notify_error("Permission refusée ! Lancez le script en administrateur/root.")
            return []
        except Exception as e:
            self.style.notify_error(f"Erreur inattendue : {str(e)}")
            return []

    def display_results(self, results_list):
        """
        Affiche proprement la liste des machines trouvées.
        """
        if not results_list:
            self.style.notify_warning("Aucun hôte trouvé.")
            return
            
        # Affichage d'un tableau simple
        print("\nIP Address\t\tMAC Address")
        print("-----------------------------------------")
        for client in results_list:
            print(f"{client['ip']}\t\t{client['mac']}")
        print("\n")

if __name__ == "__main__":
    scanner = NetworkScanner()
    # Pour tester, on peut décommenter la ligne suivante :
    # scanner.scan("192.168.1.1/24")