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

# Si ya estamos al dia con origin/main, no hay nada que subir.
if [ -z "$(git log origin/main..HEAD 2>/dev/null)" ]; then
    echo "[i] No hay commits nuevos respecto a origin/main. Nada que subir."
    exit 0
fi

echo ""
echo "===================================================================="
echo " Esto es lo que se va a subir a GitHub (origin/main -> main):"
echo "===================================================================="
git status
echo ""
echo "--- Commits a subir ---"
git log --oneline origin/main..HEAD
echo ""
echo "--- Resumen de cambios ---"
git diff --stat origin/main..HEAD
echo "===================================================================="
echo ""

read -r -p "¿Confirmas que quieres subir esto a GitHub? [s/N] " respuesta
case "$respuesta" in
    s|S|si|Si|SI|y|Y|yes|Yes)
        ;;
    *)
        echo "[i] Push cancelado. Tus commits siguen en local; vuelve a ejecutar este script cuando quieras subirlos."
        exit 0
        ;;
esac

if git push origin main; then
    echo "[+] Todo guardado en GitHub correctamente. Ya puedes cerrar el escritorio virtual."
else
    echo "[!] ERROR: No se ha podido subir a GitHub. NO cierres el escritorio todavia."
    exit 1
fi
