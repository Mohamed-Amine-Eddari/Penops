# ========================================================================================
# TITRE : SCANNER DE PORTS TCP ORIENTÉ OBJET
# AUTEUR : Étudiant ENSA-M
# TYPE : Outil de reconnaissance active (Pentest Phase 1)
# ========================================================================================

# 1. IMPORTATION DES BIBLIOTHEQUES
# ----------------------------------------------------------------------------------------
# 'socket' est la bibliothèque standard pour l'interface réseau bas niveau.
# Elle permet de manipuler les protocoles de la couche 4 (Transport) comme TCP et UDP.
import socket

# 'datetime' permet de récupérer l'heure système. 
# On l'utilise ici pour mesurer la performance du scan (début vs fin).
from datetime import datetime

class PortScanner:
    # -------------------------------------------------------------------------
    # LE CONSTRUCTEUR (__init__)
    # En Programmation Orientée Objet (POO), cette méthode est le point de départ.
    # Elle "construit" l'objet en mémoire avec ses paramètres initiaux.
    # -------------------------------------------------------------------------
    def __init__(self, target, start_port, end_port):
        """
        Initialise l'objet scanner avec la cible et la plage de ports.
        """
        # On stocke la cible (ex: 'google.com') dans une variable d'instance (self).
        # Cela rend la variable accessible partout dans la classe.
        self.target = target
        
        # Le port de début (ex: 1) et de fin (ex: 1024).
        self.start_port = start_port
        self.end_port = end_port
        
        # Liste vide [] pour stocker les résultats.
        # C'est comme un panier vide qu'on remplira avec les ports ouverts trouvés.
        self.open_ports = []
        
        # On initialise l'IP à None. Elle sera remplie par la méthode DNS plus tard.
        self.target_ip = None

    # -------------------------------------------------------------------------
    # MÉTHODE : RÉSOLUTION DNS (Couche Application -> Couche Réseau)
    # -------------------------------------------------------------------------
    def resolve_target(self):
        try:
            # socket.gethostbyname() interroge le serveur DNS configuré sur votre PC.
            # Elle traduit un nom de domaine (Couche 7) en adresse IP (Couche 3).
            # Si self.target est déjà une IP, elle la renvoie telle quelle.
            self.target_ip = socket.gethostbyname(self.target)
            
            print(f"[-] Cible identifiée : {self.target} -> IP : {self.target_ip}")
            
        except socket.gaierror:
            # 'gaierror' = Get Address Info Error.
            # Signifie que le DNS n'a pas trouvé de réponse (domaine inexistant ou pas d'internet).
            print("[-] Erreur CRITIQUE : Impossible de résoudre le nom d'hôte. Vérifiez l'adresse.")
            self.target_ip = None

    # -------------------------------------------------------------------------
    # MÉTHODE : SCAN D'UN PORT UNIQUE (Le cœur technique)
    # Cette fonction teste la connectivité vers UN seul port.
    # -------------------------------------------------------------------------
    def scan_port(self, port):
        try:
            # 1. CRÉATION DU SOCKET (L'interface de communication)
            # socket.AF_INET   : Famille d'adresses IPv4 (Internet Protocol v4).
            # socket.SOCK_STREAM : Type de socket TCP (Transmission Control Protocol).
            # Si on voulait de l'UDP, on utiliserait SOCK_DGRAM.
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            # 2. CONFIGURATION DU TIMEOUT
            # On donne 0.5 seconde au serveur pour répondre.
            # Si le port est filtré par un pare-feu, le paquet est souvent détruit (DROP) sans réponse.
            # Sans timeout, notre script attendrait indéfiniment et planterait.
            s.settimeout(0.5)
            
            # 3. TENTATIVE DE CONNEXION (Le Three-Way Handshake)
            # Le script envoie un paquet SYN.
            # connect_ex() renvoie un code numérique au lieu de lever une exception.
            # Code 0 = Le serveur a répondu SYN-ACK (Succès).
            # Code 11/10060 = Erreur ou Timeout.
            result = s.connect_ex((self.target_ip, port))
            
            # 4. LIBÉRATION DES RESSOURCES
            # Important : On doit fermer le socket immédiatement.
            # Un système d'exploitation a une limite de fichiers ouverts simultanément (File Descriptors).
            # Si on ne ferme pas, on sature la mémoire.
            s.close()

            # 5. RETOUR DU RÉSULTAT
            if result == 0:
                return True  # Port Ouvert
            else:
                return False # Port Fermé ou Filtré
            
        except Exception:
            # Filet de sécurité pour attraper toute autre erreur imprévue.
            return False

    # -------------------------------------------------------------------------
    # MÉTHODE : ORCHESTRATION (La boucle principale)
    # C'est le chef d'orchestre qui appelle scan_port() en boucle.
    # -------------------------------------------------------------------------
    def run_scan(self):
        # Sécurité : Si l'IP n'est pas définie (échec DNS), on arrête tout pour éviter un crash.
        if not self.target_ip:
            print("[-] Scan annulé : Pas d'IP cible.")
            return

        print(f"[*] Démarrage de l'analyse sur {self.target_ip}...")
        print(f"[*] Heure de début : {datetime.now()}")
        print("-" * 60) # Ligne de séparation esthétique

        try:
            # BOUCLE FOR : On itère sur la plage de ports demandée.
            # range(X, Y) s'arrête toujours à Y-1 en Python.
            # Donc on écrit (self.end_port + 1) pour inclure le dernier port.
            for port in range(self.start_port, self.end_port + 1):
                
                # Appel de la méthode technique définie plus haut.
                is_open = self.scan_port(port)
                
                if is_open:
                    # --- DETECTION DE SERVICE (Banner Grabbing basique) ---
                    try:
                        # getservbyport interroge la table locale des services (fichier /etc/services).
                        # Elle associe un numéro (ex: 80) à un nom standard (ex: 'http').
                        service_name = socket.getservbyport(port, 'tcp')
                    except:
                        # Si le port n'est pas standard (ex: 8080 ou 4444), la fonction échoue.
                        service_name = "Inconnu / Non-Standard"

                    # Affichage formaté : Port + Statut + Service (en majuscules)
                    print(f"[+] Port {port:<5} : OUVERT  --> Service : {service_name.upper()}")
                    
                    # Enregistrement dans la liste pour le rapport final
                    self.open_ports.append(port)
                    
        except KeyboardInterrupt:
            # Gestion de l'interruption utilisateur (Ctrl+C).
            # Permet de quitter proprement sans afficher un message d'erreur rouge effrayant ("Traceback").
            print("\n[!] Interruption demandée par l'utilisateur (Ctrl+C). Arrêt en cours...")
            return

        # RAPPORT FINAL
        print("-" * 60)
        print(f"[*] Scan terminé à {datetime.now()}.")
        print(f"[*] Total des ports ouverts trouvés : {len(self.open_ports)}")
        print(f"[*] Liste des ports : {self.open_ports}")

# ========================================================================================
# SECTION MAIN (Point d'entrée du script)
# Cette condition if __name__ == "__main__" sépare le code exécutable des définitions de classe.
# Elle permet d'importer ce fichier dans un autre script sans lancer le scan automatiquement.
# ========================================================================================
if __name__ == "__main__":
    
    # 1. Interaction Utilisateur (Input)
    target_input = input("Entrez l'IP ou le domaine à scanner (ex: scanme.nmap.org) : ")
    
    # 2. Instanciation
    # On crée l'objet 'scanner' à partir du plan 'PortScanner'.
    # On configure ici une plage large : du port 20 (FTP-Data) au port 1024 (Services privilégiés).
    # Note : Scanner 1000 ports peut prendre 1 à 2 minutes selon la vitesse.
    scanner = PortScanner(target_input, 20, 1024)
    
    # 3. Résolution DNS
    scanner.resolve_target()
    
    # 4. Lancement du moteur de scan
    scanner.run_scan()