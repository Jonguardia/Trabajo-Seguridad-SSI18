#!/bin/bash
set -e

git add -A

if git diff --cached --quiet; then
    echo "[i] No hay cambios nuevos que commitear."
else
    git commit -m "Avance $(date '+%Y-%m-%d %H:%M')"
fi

echo "[i] Sincronizando con GitHub antes de subir..."
if ! git pull --rebase origin main; then
    echo "[!] ERROR: el pull --rebase ha encontrado conflictos."
    echo "    NO cierres el escritorio. Revisa 'git status' y resuelve los conflictos a mano,"
    echo "    o pide ayuda antes de seguir."
    exit 1
fi

if git push origin main; then
    echo "[+] Todo guardado en GitHub correctamente. Ya puedes cerrar el escritorio virtual."
else
    echo "[!] ERROR: No se ha podido subir a GitHub. NO cierres el escritorio todavia."
    exit 1
fi
