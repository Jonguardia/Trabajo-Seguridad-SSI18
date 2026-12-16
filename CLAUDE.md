# Proyecto: Trabajo Final SSI18

Asignatura de Seguridad Informática (SSI), grupo SSI18.
Binario del profesorado disponible en 10.6.31.40:4218 (a partir de la semana indicada por el profesor).

## Estructura del repo
- `Trabajo Final SSI Parte 1/`: app en C con TUI (gestión de usuarios + CRUD de datos + persistencia en ficheros) con una vulnerabilidad Buffer Overflow propia que salta a `win()`. Incluye `exploit.py` local.
- `Trabajo Final SSI Parte 2/`: exploit contra el binario proporcionado por el profesorado, debe llegar a `execute_cmd`. Acepta IP como argv[1] y puerto como argv[2].
- `Trabajo Final SSI Parte 3/`: módulo Ruby para Metasploit.
- `memoria.md`: documento técnico final, máximo 6 páginas, formato Markdown, sin imágenes ni capturas.

## Arquitectura (confirmado)
- Binario del profesorado (`telnet.4/telnetd4.32.bin`): ELF 32-bit, Intel 80386, no stripped. Confirmado con `file`.
- Mi aplicación (`biblioteca_64`) se compila en 64 bits → arquitectura contraria, correcto según el enunciado.
- Los binarios de entrega se compilan y se prueban en Linux (la máquina de laboratorio o WSL2), nunca en Windows. No se suben `.exe` al repo.

## Parte 1 — Estado verificado (12/12, sesión de revisión)
- Compilación limpia con el Makefile (`make 64`), sin warnings.
- BOF confirmado funcionando de verdad ejecutando el binario (no solo leyendo código):
  - `username` vulnerable está en `rbp-0x30`, dirección de retorno en `rbp+0x8` (medido con gdb, `disassemble login_user`).
  - **Offset real hasta la dirección de retorno: 56 bytes** (NO 40, que es el valor que trae por defecto `exploit.py` y documenta el README — está mal y hay que corregirlo).
  - Comando que SÍ funciona: `python3 exploit.py --binary ./biblioteca_64 --win <addr de win con nm> --offset 56 --bits 64` → imprime la flag real.
  - Pendiente: cambiar el default de `exploit.py` (línea del offset, `44 if 32 else 40` → 56) y el ejemplo del README.
- Checklist de requisitos del PDF (TUI, usuarios, CRUD, ficheros, ≥3 operaciones, modularidad): todos cumplidos.
- `passwd.txt` (en Parte 1 y Parte 2): confirmado con `grep` que NO se usa en ningún `.c`/`.h` — es un fichero huérfano con formato de `/etc/passwd` falso, no pertenece a la entrega. Borrar.
- Limpieza pendiente de aplicar: borrar `passwd.txt` (Parte 1 y 2), borrar `biblioteca_32.exe`/`biblioteca_64.exe` de la Parte 2, decidir si se mantiene `telnet.4/` en el repo (no es parte de la entrega).

## Reglas de trabajo
- Antes de cualquier `git push`, ejecutar `git status` y mostrarme qué se va a subir antes de confirmarlo.
- No modificar `flag.txt`, `usuarios.dat` ni `libros.dat` de ejemplo sin avisar primero.
- Al terminar una funcionalidad o parte, preguntar antes de pasar a la siguiente.
- Para probar el exploit local, usar: `socat TCP-LISTEN:PUERTO,reuseaddr,fork EXEC:./binario`
- La flag remota de la Parte 2 está en `/flags/<usuario>_flag.txt` (NO en `/flag/flag.txt`; corregido tras localizarla por tanteo con `find` — en nuestro caso `/flags/ssi18_flag.txt`, legible solo por el usuario `ssi18` que ejecuta el binario); la de la Parte 1 en `./flag.txt`.
- Para cualquier offset de BOF (Parte 1 o Parte 2), no asumir valores de ejemplos — medirlo con gdb (`disassemble <función>`, comprobar `rbp` de buffer vulnerable vs `rbp+0x8` de retorno) y verificarlo ejecutando el exploit contra el binario real antes de darlo por bueno.

## Estado actual
- [x] Parte 1: TUI completa
- [x] Parte 1: vulnerabilidad BOF introducida y función win()
- [x] Parte 1: exploit local funcional (offset corregido a 56, verificado en dos máquinas: sesión de revisión y la VM Xubuntu del alumno, flag `SSI{buffer_overflow_academico}` obtenida en ambas)
- [x] Parte 1: limpieza aplicada (passwd.txt borrados, offset corregido en exploit.py/README; commit `f40b2f2`)
- [x] **Parte 1: COMPLETA Y ENTREGABLE**
- [x] Parte 2: offset real medido con gdb + patrón cíclico de pwntools = **372 bytes** hasta la dirección de retorno en `verifyUserPass` (buffer `gets()` en `ebp-0x170`); sin canario activo en esa función concreta aunque el binario sí lo tenga a nivel global (solo protege funciones internas de glibc)
- [x] Parte 2: exploit funcional contra `execute_cmd` (`0x0804a052`, llama a `system("/bin/sh ")`) verificado contra el binario real en `10.6.31.40:4218`, shell obtenida como usuario `ssi18`, flag `trabajo{db572e8a51665e4a3b4e7b0f06517320}` capturada en `/flags/ssi18_flag.txt`
- [x] **Parte 2: carpeta limpiada** — se eliminó un duplicado accidental del código de `biblioteca_64` (Parte 1) que estaba en "Trabajo Final SSI Parte 2"; ahora contiene el `exploit.py` y `README.md` reales de esta parte
- [x] Parte 2: `telnet.4/etc/passwd` (symlink de pruebas locales) se mantiene en el repo — util para reproducir la prueba local sin depender del servidor del laboratorio
- [x] **Parte 2: COMPLETA Y ENTREGABLE**
- [x] Parte 3: módulo Metasploit (Ruby) (`ssi18_telnetd_bof.rb`) — payload-agnóstico (`Platform => 'linux'`, `Arch => ARCH_X86`, sin restricciones de payload), verificado con Meterpreter, y validado en una instalación limpia de Metasploit (Docker oficial, sin configuraciones particulares del entorno de desarrollo)
- [x] **Parte 3: COMPLETA Y ENTREGABLE**
- [x] Parte 4: memoria técnica (`memoria.md`) — Markdown, sin imágenes, 6 páginas exactas (comprobado con `pandoc`+`pdfinfo`), cubre problemas encontrados, metodología, análisis, justificación técnica y explotación de las tres partes
- [x] **Parte 4: COMPLETA Y ENTREGABLE**