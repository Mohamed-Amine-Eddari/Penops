
"""
Module: network_scanner.py
"""
import sys
import os
import scapy.all as scapy

# --- IMPORTATION UNIVERSELLE ---
try:
    current_folder = os.path.dirname(os.path.abspath(__file__))
    if current_folder not in sys.path:
        sys.path.append(current_folder)
    from tool_style import ToolStyle
except ImportError:
    print("Erreur critique : Impossible d'importer ToolStyle.")
    sys.exit(1)

class NetworkScanner:
    def __init__(self):
        self.style = ToolStyle()

    def scan(self, ip):
        self.style.notify_info(f"Démarrage du scan ARP sur la cible : {ip} ...")
        try:
            arp_request = scapy.ARP(pdst=ip)
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
            
            clients_list = []
            for element in answered_list:
                client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
                clients_list.append(client_dict)
            return clients_list

        except PermissionError:
            self.style.notify_error("Permission refusée ! Lancez le script en administrateur/root.")
            return []
        except Exception as e:
            self.style.notify_error(f"Erreur inattendue : {str(e)}")
            return []

    def display_results(self, results_list):
        if not results_list:
            self.style.notify_warning("Aucun hôte trouvé.")
            return
        print("\nIP Address\t\tMAC Address")
        print("-----------------------------------------")
        for client in results_list:
            print(f"{client['ip']}\t\t{client['mac']}")
        print("\n")

if __name__ == "__main__":
    scanner = NetworkScanner()
    # Test simple