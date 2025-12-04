import shodan
import sys

class ShodanScanner:
    def __init__(self):
        self.api_key = None
        self.api = None

    def authenticate(self):
        """Demande et valide la clé API Shodan"""
        print("\n--- Configuration Shodan ---")
        self.api_key = input("Entrez votre clé API Shodan : ").strip()
        
        if not self.api_key:
            print("[!] Aucune clé fournie. Retour au menu.")
            return False

        try:
            self.api = shodan.Shodan(self.api_key)
            # On fait un test simple pour voir si la clé est valide
            self.api.info()
            print("[+] Clé API valide.")
            return True
        except shodan.APIError as e:
            print(f"[!] Erreur de clé API : {e}")
            return False

    def scan_ip(self, ip_address):
        """Scan une IP spécifique"""
        try:
            print(f"\n[*] Recherche d'informations pour : {ip_address}...")
            host = self.api.host(ip_address)

            print(f"\n--- Résultats pour {ip_address} ---")
            print(f"Organisation : {host.get('org', 'n/a')}")
            print(f"OS           : {host.get('os', 'n/a')}")
            
            print(f"\n[+] Ports ouverts :")
            for item in host['data']:
                port = item['port']
                banner = item['data'].replace('\n', ' ').strip()[:50] # Aperçu de la bannière
                print(f"    - Port {port}: {banner}...")

            # Affichage des vulnérabilités si disponibles
            if 'vulns' in host:
                print(f"\n[!] Vulnérabilités détectées :")
                for vuln in host['vulns']:
                    print(f"    - {vuln}")
            else:
                print("\n[+] Aucune vulnérabilité listée publiquement.")

        except shodan.APIError as e:
            print(f"[!] Erreur Shodan : {e}")
        except Exception as e:
            print(f"[!] Une erreur est survenue : {e}")

    def run(self):
        """Fonction principale appelée par le menu"""
        if not self.authenticate():
            return

        while True:
            target = input("\nEntrez l'IP cible (ou 'q' pour quitter) : ").strip()
            if target.lower() == 'q':
                break
            
            if target:
                self.scan_ip(target)