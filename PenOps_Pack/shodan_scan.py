"""
Module: shodan_scan.py
Description: Module OSINT connectant le framework à l'API Shodan.
             Permet de scanner une IP pour identifier l'OS, l'organisation, 
             les ports ouverts (avec bannières) et les vulnérabilités (CVE) connues.
             
             Note : Ce module interroge les serveurs de Shodan, pas la cible directement.
             C'est donc plus discret qu'un scan Nmap classique.
             
Auteur : MOHAMED AMINE EDDARI & HAITAM EL KAZBARI
"""
import shodan 
import sys

class ShodanScanner:
    """
    Classe client pour interagir avec le moteur de recherche Shodan.
    """
    def __init__(self):
        self.api_key = None
        self.api = None

    def authenticate(self):
        """
        Gère la connexion à l'API.
        La clé n'est pas stockée en dur dans le code pour des raisons de sécurité.
        """
        print("\n--- Configuration Shodan ---")
        self.api_key = input("Entrez votre clé API Shodan : ").strip()
        
        if not self.api_key:
            print("[!] Aucune clé fournie. Retour au menu.")
            return False

        try:
            # 1. Initialisation du client Shodan avec la clé fournie
            self.api = shodan.Shodan(self.api_key)
            
            # 2. Vérification de la validité de la clé (Ping)
            # La méthode info() renvoie les détails du compte (crédits, etc.).
            # Si la clé est fausse, elle déclenche une exception immédiate.
            self.api.info()
            print("[+] Clé API valide. Connexion établie.")
            return True
            
        except shodan.APIError as e:
            # Gestion des erreurs spécifiques (Clé invalide, Compte bloqué...)
            print(f"[!] Erreur de clé API : {e}")
            return False

    def scan_ip(self, ip_address):
        """
        Interroge Shodan pour obtenir le rapport complet sur une IP.
        
        Args:
            ip_address (str): L'adresse IP publique à vérifier.
        """
        try:
            print(f"\n[*] Recherche d'informations pour : {ip_address}...")
            
            # --- REQUÊTE PRINCIPALE ---
            # .host() est la fonction clé : elle télécharge tout le JSON concernant l'IP.
            host = self.api.host(ip_address)

            # --- AFFICHAGE DES MÉTADONNÉES ---
            print(f"\n--- Résultats pour {ip_address} ---")
            # .get() est utilisé pour éviter un crash si l'info 'org' ou 'os' est manquante
            print(f"Organisation : {host.get('org', 'n/a')}")
            print(f"OS           : {host.get('os', 'n/a')}")
            
            # --- AFFICHAGE DES PORTS ET BANNIÈRES ---
            print(f"\n[+] Ports ouverts :")
            # 'data' est une liste contenant les détails techniques pour chaque port ouvert
            for item in host['data']:
                port = item['port']
                # La "bannière" est le texte renvoyé par le service (ex: version SSH, Apache...)
                # On nettoie les sauts de ligne (\n) pour garder l'affichage propre
                banner = item['data'].replace('\n', ' ').strip()[:50] 
                print(f"    - Port {port}: {banner}...")

            # --- AFFICHAGE DES VULNÉRABILITÉS (CVE) ---
            # Shodan possède une liste 'vulns' si des failles connues sont détectées.
            if 'vulns' in host:
                print(f"\n[!] Vulnérabilités détectées :")
                for vuln in host['vulns']:
                    # vuln contient l'ID de la faille (ex: CVE-2019-0708)
                    print(f"    - {vuln}")
            else:
                print("\n[+] Aucune vulnérabilité listée publiquement.")

        except shodan.APIError as e:
            # Erreur classique : "No information available for that IP"
            # Cela arrive si l'IP n'a pas encore été scannée par les robots de Shodan.
            print(f"[!] Erreur Shodan : {e}")
        except Exception as e:
            print(f"[!] Une erreur est survenue : {e}")

    def run(self):
        """
        Boucle principale du module (Menu interactif).
        """
        # On vérifie l'auth avant d'entrer dans la boucle
        if not self.authenticate():
            return

        while True:
            target = input("\nEntrez l'IP cible (ou 'q' pour quitter) : ").strip()
            # Sortie propre
            if target.lower() == 'q':
                break
            
            if target:
                self.scan_ip(target)