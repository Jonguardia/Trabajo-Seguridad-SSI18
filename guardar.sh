#!/bin/bash
git add .
git commit -m "Avance $(date '+%Y-%m-%d %H:%M')"
git push
echo "[+] Todo guardado en GitHub. Ya puedes cerrar el escritorio virtual."
