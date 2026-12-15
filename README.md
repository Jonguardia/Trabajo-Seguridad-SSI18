# 🛡️ Trabajo Final SSI — Grupo 18 (SSI18)

Repositorio de desarrollo para las cuatro fases del proyecto de explotación de binarios (*Buffer Overflow*), desarrollo de exploits en Python y módulo de Metasploit en Ruby.

---

## 🌐 1. Datos del Objetivo y Entorno

| Parámetro | Valor |
| :--- | :--- |
| **Grupo** | `SSI18` (Grupo 18) |
| **IP Servidor Remoto** | `10.6.31.40` |
| **Puerto Remoto** | `4218` |
| **Ruta Flag Remota (Parte 2)** | `/flags/<usuario>_flag.txt` (p. ej. `/flags/ssi18_flag.txt`; la ruta inicial `/flag/flag.txt` no existía, se localizó por tanteo con `find`) |
| **Ruta Flag Local (Parte 1)** | `./flag.txt`, junto al ejecutable `biblioteca_64` |

---

## 🐧 2. Flujo de Trabajo en Linux (Escritorio Virtual)

### 🚀 Al abrir un escritorio virtual nuevo (1 solo comando)
Copia y pega esta línea completa en la terminal para clonar el proyecto,
configurar Git, crear la flag de prueba e instalar `pwntools`. Git pedirá tus
credenciales de GitHub la primera vez (usuario + *Personal Access Token* como
contraseña, nunca el token escrito en este fichero):

```bash
cd ~/Escritorio && git clone https://github.com/Jonguardia/Trabajo-Seguridad-SSI18.git && cd Trabajo-Seguridad-SSI18 && chmod +x *.sh && ./setup.sh
```

> ⚠️ Nunca pegues un *Personal Access Token* directamente en la URL de un
> comando que vaya a quedar guardado en un fichero del repositorio (como
> este README): queda expuesto en el historial de git para siempre, incluso
> si lo borras despues. Si git te pide contrasena al clonar o hacer push,
> pegalo solo ahi, en el prompt interactivo.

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
  python3 exploit.py 127.0.0.1 4218
  python3 exploit.py 10.6.31.40 4218
  ```

---

## 📁 5. Estructura del Repositorio

```text
Trabajo-Seguridad-SSI18/
├── Trabajo Final SSI Parte 1/     # App TUI en C (biblioteca_64), Makefile, win() y exploit.py
├── Trabajo Final SSI Parte 2/     # Exploit remoto (exploit.py) para el binario del profesorado
├── Trabajo Final SSI Parte 3/     # Módulo Metasploit (ssi18_telnetd_bof.rb) + README técnico
├── memoria.md                     # Parte 4: memoria técnica (máx. 6 páginas, Markdown)
├── Entrega Trabajo Final SSI18/   # Carpeta final: SOLO los ficheros exigidos por el enunciado,
│                                  # lista para descargar y subir a la plataforma del curso
├── telnet.4/                      # Binario del profesorado + etc/passwd simbólico para pruebas locales
├── setup.sh                       # Configuración automática al iniciar escritorio virtual Linux
├── guardar.sh                     # Subida rápida a GitHub desde Linux
├── guardar.bat                    # Subida rápida a GitHub desde Windows
├── trabajo.pdf                    # Enunciado oficial de la práctica
├── CLAUDE.md                      # Notas de trabajo y estado del proyecto (no es entregable)
└── README.md                      # Esta guía rápida
```

> Lo único que hay que entregar a la plataforma del curso está dentro de
> `Entrega Trabajo Final SSI18/`. El resto de ficheros (READMEs, `ANALISIS.md`,
> `CLAUDE.md`, `trabajo.pdf`, `telnet.4/`, scripts de git) son documentación y
> apoyo de desarrollo, no entregables.