#!/bin/bash

# ==========================================
# CONFIGURATION DU SCRIPT
# ==========================================
# Le nom de la commande finale à taper dans le terminal
TOOL_NAME="Penops"

# Le nom exact du dossier qui contient tes fichiers python (main.py, etc.)
TOOL_DIR="PenOps_Pack"

# L'endroit où le code sera copié dans le système (standard Linux)
INSTALL_DIR="/usr/local/lib/$TOOL_NAME"

# L'endroit où le raccourci de commande sera créé
BIN_PATH="/usr/local/bin/$TOOL_NAME"

# Le fichier contenant la liste des bibliothèques à installer
REQUIREMENTS_FILE="requirements.txt"

# ==========================================
# 1. VÉRIFICATION DES DROITS ADMINISTRATEUR
# ==========================================
# On vérifie si l'utilisateur est "root" (UID 0). 
# Sinon, on relance le script avec "sudo".
if [ "$EUID" -ne 0 ]; then
    echo " Ce script nécessite des droits administrateur."
    echo " Relancement automatique avec sudo..."
    exec sudo bash "$0" "$@"
fi

echo " Début de l'installation de $TOOL_NAME..."

# ==========================================
# 2. VÉRIFICATION DE PYTHON ET PIP
# ==========================================
# On vérifie si 'pip3' (le gestionnaire de paquets Python) est installé.
# Si non, on tente de l'installer via apt.
if ! command -v pip3 &> /dev/null; then
    echo "pip3 n'est pas installé. Tentative d'installation..."
    apt update && apt install -y python3-pip
fi

# ==========================================
# 3. INSTALLATION DES DÉPENDANCES
# ==========================================
# On vérifie que le fichier requirements.txt est bien présent à côté du script.
if [[ ! -f "$REQUIREMENTS_FILE" ]]; then
    echo " ERREUR : Le fichier $REQUIREMENTS_FILE est introuvable."
    echo " Assurez-vous qu'il est dans le même dossier que ce script."
    exit 1
fi

echo " Installation des librairies Python (scapy, requests, etc.)..."
# L'option --break-system-packages est nécessaire sur les versions récentes de Kali/Debian
pip3 install -r "$REQUIREMENTS_FILE" --break-system-packages 2> /dev/null
echo " Bibliothèques installées."

# ==========================================
# 4. COPIE DES FICHIERS DU PROJET
# ==========================================
# On crée le dossier de destination s'il n'existe pas
mkdir -p "$INSTALL_DIR"

# On vérifie que ton dossier de code source existe bien ici
if [[ ! -d "$TOOL_DIR" ]]; then
    echo " ERREUR : Le dossier '$TOOL_DIR' est introuvable."
    exit 1
fi

echo "Copie des fichiers vers $INSTALL_DIR..."
# Copie récursive (-r) du contenu de ton dossier vers le dossier système
cp -r "$TOOL_DIR/"* "$INSTALL_DIR/"

# ==========================================
# 5. CONFIGURATION DLANCEMENT
# ==========================================
# On vérifie que main.py a bien été copié
if [[ ! -f "$INSTALL_DIR/main.py" ]]; then
    echo " ERREUR : Le fichier main.py n'a pas été trouvé après la copie."
    exit 1
fi

# On donne les droits d'exécution (+x) au fichier principal
chmod +x "$INSTALL_DIR/main.py"

# On crée un petit script "lanceur" dans /usr/local/bin
# Cela permet de taper juste "Penops" n'importe où dans le terminal
echo "Création du raccourci commande..."
rm -f "$BIN_PATH" # Supprime l'ancien si existant
# Création du fichier qui dit : "Lance python3 avec le fichier main.py"
echo -e "#!/bin/bash\npython3 \"$INSTALL_DIR/main.py\" \"\$@\"" > "$BIN_PATH"
# On rend ce raccourci exécutable
chmod +x "$BIN_PATH"

# ==========================================
# 6. FIN
# ==========================================
echo ""
echo " Installation terminée avec succès !"
echo " Vous pouvez maintenant lancer l'outil en tapant : $TOOL_NAME"
