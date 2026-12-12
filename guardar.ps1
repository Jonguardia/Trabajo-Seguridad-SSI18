git add .
git commit -m "Avance Windows $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
git pull --rebase
git push
if ($LASTEXITCODE -eq 0) {
    Write-Host "[+] Todo guardado en GitHub correctamente." -ForegroundColor Green
} else {
    Write-Host "[!] ERROR: No se pudo subir a GitHub. Revisa el mensaje de arriba." -ForegroundColor Red
}
