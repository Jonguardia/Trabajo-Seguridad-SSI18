#!/bin/bash
git config user.name "Jonguardia"
git config user.email "tu_correo_de_github@ejemplo.com"

echo "FLAG{prueba_local_ssi18}" > /tmp/flag.txt
python3 -c "import pwn" 2>/dev/null || pip install pwntools --break-system-packages --quiet

echo "[+] Entorno configurado y listo."
