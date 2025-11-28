# Importation de 'tabulate' pour afficher des tableaux propres dans le terminal
# Utile pour les rapports de pentest.
from tabulate import tabulate 

# Importation des modules spécifiques de Scapy
# Ether : Pour créer des trames Ethernet (Couche 2 OSI)
# ARP : Pour créer des paquets ARP (Address Resolution Protocol)
# srp : Fonction "Send & Receive Packet" (pour envoyer et recevoir en couche 2)
from scapy.all import Ether, ARP, srp

# On importe tout scapy pour gérer les erreurs globales si nécessaire
import scapy.all as scapy 

class NetworkScanner:
    # Le constructeur (__init__) initialise les variables de base
    def __init__(self, target_network="192.168.100.0/24", interface=None):
        self.target = target_network    # La plage d'IP à scanner (ex: le sous-réseau complet)
        self.interface = interface      # L'interface réseau (ex: eth0, wlan0). Si None, Scapy choisit auto.
        self.broadcastMac = "ff:ff:ff:ff:ff:ff" # L'adresse MAC universelle pour parler à TOUT LE MONDE
        self.macList = []               # Liste vide qui stockera les résultats (IP + MAC trouvées)

    def scan_network(self):
        print(f"[*] Démarrage du scan sur {self.target}...")
        
        try:
            # --- ETAPE 1 : Création du Paquet ---
            # 1. On crée une trame Ethernet destinée au broadcast (ff:ff...)
            ether_part = Ether(dst=self.broadcastMac)
            # 2. On crée la requête ARP : "Qui a cette IP ?" (pdst = Packet Destination)
            arp_part = ARP(pdst=self.target)
            # 3. On encapsule ARP dans Ethernet avec l'opérateur '/'
            # Cela crée un paquet complet prêt à être envoyé sur le câble/wifi
            packet = ether_part / arp_part
            
            # --- ETAPE 2 : Envoi et Réception ---
            # srp renvoie deux listes : (réponses reçues, paquets sans réponse)
            # On utilise '_' pour ignorer les paquets sans réponse (on s'en fiche)
            # timeout=2 : On attend 2 secondes max une réponse
            # inter=0.1 : On attend 0.1s entre chaque paquet pour ne pas flooder le réseau
            # verbose=False : On cache les messages de debug de Scapy
            ans, _ = srp(packet, timeout=2, iface=self.interface, inter=0.1, verbose=False)
            
            # --- ETAPE 3 : Traitement des résultats ---
            # On vide la liste précédente pour éviter les doublons si on relance le scan
            self.macList = []
            
            # On boucle sur chaque réponse reçue (ans contient des paires [paquet_envoyé, paquet_reçu])
            for sent_packet, received_packet in ans:
                # received_packet.psrc = Protocol Source (Adresse IP de la machine qui a répondu)
                # received_packet.hwsrc = Hardware Source (Adresse MAC de la machine qui a répondu)
                self.macList.append([received_packet.psrc, received_packet.hwsrc])
                
        # Gestion des erreurs de privilèges (très fréquent avec Scapy)
        except PermissionError:
            print("[!] Erreur CRITIQUE : Vous devez lancer ce script avec 'sudo' (root).")
            # On arrête tout car sans root, on ne peut pas toucher à la carte réseau directement
            exit()
        except Exception as e:
            print(f"[!] Erreur inattendue: {e}")

    def print_table(self):
        # Vérification si la liste est vide (personne n'a répondu ou scan échoué)
        if not self.macList:
            print("[-] Aucune machine trouvée ou scan bloqué par un pare-feu.")
        else:
            # Affichage propre avec headers et un style de grille
            print(tabulate(self.macList, headers=["Adresse IP", "Adresse MAC"], tablefmt="fancy_grid"))

# --- Partie Main (Point d'entrée du script) ---
def main_net(): 
    # On demande à l'utilisateur quelle plage IP scanner
    ip = input("Adresse réseau (ex: 192.168.1.0/24) : ")
    
    # Si l'utilisateur appuie juste sur Entrée, on met une valeur par défaut
    if not ip:
        ip = "192.168.1.0/24" 
        
    # On demande l'interface (optionnel)
    inter = input("Interface (Laisser vide pour defaut) : ")
    
    # Si vide, on passe None au constructeur pour qu'il se débrouille
    if inter == "":
        inter = None
        
    # 1. Création de l'objet scanner
    n = NetworkScanner(ip, inter)
    # 2. Lancement du scan technique
    n.scan_network()
    # 3. Affichage du rapport
    n.print_table()

# Cette condition vérifie si le script est lancé directement (pas importé ailleurs)
if __name__ == "__main__":
    main_net()