#!/bin/bash
git add .
git commit -m "Avance $(date '+%Y-%m-%d %H:%M')"
if git push; then
    echo "[+] Todo guardado en GitHub correctamente. Ya puedes cerrar el escritorio virtual."
else
    echo "[!] ERROR: No se ha podido subir a GitHub. NO cierres el escritorio todavia."
fi
