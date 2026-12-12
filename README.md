# 🛡️ Trabajo Final SSI — Grupo 18 (SSI18)

Repositorio de desarrollo para las cuatro fases del proyecto de explotación de binarios (*Buffer Overflow*), desarrollo de exploits en Python y módulo de Metasploit en Ruby.

---

## 🌐 1. Datos del Objetivo y Entorno

| Parámetro | Valor |
| :--- | :--- |
| **Grupo** | `SSI18` (Grupo 18) |
| **IP Servidor Remoto** | `10.6.31.40` |
| **Puerto Remoto** | `4218` |
| **Ruta Flag Remota** | `/flag/flag.txt` |
| **Ruta Flag Local (pruebas)** | `/tmp/flag.txt` (o `/flag.txt` en Parte 1) |

---

## 🐧 2. Flujo de Trabajo en Linux (Escritorio Virtual)

### 🚀 Al abrir un escritorio virtual nuevo (1 solo comando)
Copia y pega esta línea completa en la terminal (sustituyendo `TU_TOKEN` por tu *Personal Access Token* de GitHub) para clonar el proyecto, configurar Git, crear la flag de prueba e instalar `pwntools`:

```bash
cd ~/Escritorio && git clone https://Jonguardia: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@github.com/Jonguardia/Trabajo-Seguridad-SSI18.git && cd Trabajo-Seguridad-SSI18 && chmod +x *.sh && ./setup.sh
```

### 🔄 Si ya tienes la carpeta clonada y quieres bajar cambios
```bash
git pull
```

### 💾 Antes de cerrar el escritorio virtual (Guardar en GitHub)
Ejecuta este script para hacer `add`, `commit` con fecha/hora y `push` automático:

```bash
./guardar.sh
```

---

## 🪟 3. Flujo de Trabajo en Windows (PowerShell)

### 💾 Subir avances a GitHub desde Windows
Desde la carpeta `C:\Users\jongu\Desktop\Trabajo David Jon`, ejecuta:

```powershell
.\guardar.bat
```

---

## 🛠️ 4. Comandos Rápidos de Análisis y Pruebas

* **Motrar el arbol**
  ```bash
  tree /f
  ```

* **Comprobar arquitectura del binario del laboratorio (32 vs 64 bits):**
  ```bash
  file ./binario
  ```

* **Emular el servicio remoto en local con `socat` (Parte 2):**
  ```bash
  socat TCP-LISTEN:4218,reuseaddr,fork EXEC:./binario
  ```

* **Lanzar exploit remoto contra local o laboratorio (Parte 2):**
  ```bash
  python3 exploit_remote.py 127.0.0.1 4218
  python3 exploit_remote.py 10.6.31.40 4218
  ```

---

## 📁 5. Estructura del Repositorio

```text
Trabajo-Seguridad-SSI18/
├── Trabajo Final SSI Parte 1/   # App TUI en C (biblioteca), Makefile, win() y exploit.py
├── Trabajo Final SSI Parte 2/   # Exploit remoto (exploit_remote.py) para el binario de laboratorio
├── setup.sh                     # Configuración automática al iniciar escritorio virtual Linux
├── guardar.sh                   # Subida rápida a GitHub desde Linux
├── guardar.bat                  # Subida rápida a GitHub desde Windows
├── trabajo.pdf                  # Enunciado oficial de la práctica
└── README.md                    # Esta guía rápida
```