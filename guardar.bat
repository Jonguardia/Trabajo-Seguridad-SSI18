@echo off
git add -A

git diff --cached --quiet
if %errorlevel% == 0 (
    echo [i] No hay cambios nuevos que commitear.
) else (
    git commit -m "Avance Windows %date% %time%"
)

echo [i] Sincronizando con GitHub antes de subir...
git pull --rebase origin main
if errorlevel 1 (
    echo [!] ERROR: el pull --rebase ha encontrado conflictos.
    echo     NO cierres el escritorio. Revisa "git status" y resuelve los conflictos a mano,
    echo     o pide ayuda antes de seguir.
    exit /b 1
)

git push origin main
if errorlevel 1 (
    echo [!] ERROR: No se ha podido subir a GitHub. NO cierres el escritorio todavia.
    exit /b 1
) else (
    echo [+] Todo guardado en GitHub correctamente. Ya puedes cerrar el escritorio virtual.
)
