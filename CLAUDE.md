# Proyecto: Trabajo Final SSI18

Asignatura de Seguridad Informática (SSI), grupo SSI18.
Binario del profesorado disponible en 10.6.31.40:4218 (a partir de la semana indicada por el profesor).

## Estructura del repo
- `Trabajo Final SSI Parte 1/`: app en C con TUI (gestión de usuarios + CRUD de datos + persistencia en ficheros) con una vulnerabilidad Buffer Overflow propia que salta a `win()`. Incluye `exploit.py` local.
- `Trabajo Final SSI Parte 2/`: exploit contra el binario proporcionado por el profesorado, debe llegar a `execute_cmd`. Acepta IP como argv[1] y puerto como argv[2].
- `Trabajo Final SSI Parte 3/` (pendiente de crear): módulo Ruby para Metasploit.
- `memoria.md` (pendiente de crear): documento técnico final, máximo 6 páginas, formato Markdown, sin imágenes ni capturas.

## Arquitectura
- Binario del profesorado (`telnet.4/telnetd4.32.bin`): ELF 32-bit, Intel 80386, no stripped. Confirmado con `file`.
- Mi aplicación (`biblioteca_64`) se compila en 64 bits → arquitectura contraria, correcto según el enunciado.
- Los binarios de entrega se compilan y se prueban en Linux (la máquina de laboratorio o WSL2), nunca en Windows. No se suben `.exe` al repo.

## Reglas de trabajo
- Antes de cualquier `git push`, ejecutar `git status` y mostrarme qué se va a subir antes de confirmarlo.
- No modificar `flag.txt`, `usuarios.dat` ni `libros.dat` de ejemplo sin avisar primero.
- Al terminar una funcionalidad o parte, preguntar antes de pasar a la siguiente.
- Para probar el exploit local, usar: `socat TCP-LISTEN:PUERTO,reuseaddr,fork EXEC:./binario`
- La flag remota de la Parte 2 está en `/flag/flag.txt`; la de la Parte 1 en `./flag.txt`.

## Estado actual
- [ ] Parte 1: TUI completa
- [ ] Parte 1: vulnerabilidad BOF introducida y función win()
- [ ] Parte 1: exploit local funcional
- [ ] Parte 2: exploit contra binario del profesorado
- [ ] Parte 3: módulo Metasploit (Ruby)
- [ ] Parte 4: memoria técnica