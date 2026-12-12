#!/bin/bash
git config user.name "Jonguardia"
git config user.email "jonguardiarriazu@ejemplo.com"

# Recuerda el token de GitHub tras la primera vez que lo pegues en esta
# sesion de VM (git pull o git push te lo pedira como "contrasena"), para no
# tener que escribirlo en cada comando. Se guarda en ~/.git-credentials,
# fuera del repositorio, nunca se sube a GitHub.
git config --global credential.helper store

echo "FLAG{prueba_local_ssi18}" > /tmp/flag.txt
python3 -c "import pwn" 2>/dev/null || pip install pwntools --break-system-packages --quiet

echo "[+] Entorno configurado y listo."
