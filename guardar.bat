@'
@echo off
git add .
git commit -m "Avance Windows"
git pull --rebase
git push
if %errorlevel% equ 0 (
    echo [+] Todo guardado en GitHub correctamente.
) else (
    echo [!] ERROR: No se pudo subir a GitHub. Revisa el mensaje de arriba.
)
'@ | Set-Content -Path guardar.bat -Encoding ASCII