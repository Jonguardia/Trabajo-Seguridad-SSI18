# Memoria técnica — Trabajo Final SSI (grupo SSI18)

> Documento máximo 6 páginas, sin imágenes ni capturas. Todas las
> afirmaciones de este documento están respaldadas por ejecución real
> (gdb, el binario correspondiente, o el servidor remoto), nunca por
> cálculo teórico sin verificar — ver la metodología de cada parte.

## 1. Introducción y arquitecturas

El trabajo consta de cuatro partes: una aplicación propia en C con una
vulnerabilidad de *buffer overflow* (BOF) introducida deliberadamente y
su exploit local (Parte 1); un exploit remoto contra un binario cerrado
proporcionado por el profesorado (Parte 2); un módulo de Metasploit en
Ruby que generaliza esa segunda vulnerabilidad a cualquier payload
(Parte 3); y esta memoria (Parte 4).

Por requisito del enunciado, la aplicación propia y el binario del
profesorado usan arquitecturas opuestas: `biblioteca_64` se compila en
64 bits, mientras que `telnetd4.32.bin` es un ELF de 32 bits, Intel
80386, confirmado con `file`.

## 2. Parte 1 — BOF propio en `biblioteca_64`

### 2.1 La vulnerabilidad

La vulnerabilidad está en `login_user()` (`auth.c`): el nombre de
usuario se lee en un buffer de entrada de 256 bytes y se copia con
`strcpy()` — sin comprobación de tamaño — a una variable local de 32
bytes. Una entrada de usuario suficientemente larga desborda la pila y
puede sobrescribir la dirección de retorno de la función, redirigiendo
la ejecución a `win()`, una función nunca invocada desde el flujo
normal del programa, que muestra el contenido de `flag.txt`.

### 2.2 Metodología: medir el offset, no asumirlo

El script de exploit de partida (`exploit.py`) traía un offset por
defecto de 40 bytes para el caso de 64 bits, heredado de un ejemplo
genérico. Siguiendo la regla de trabajo del proyecto de no asumir
ningún offset de BOF sin medirlo, se desensambló la función real con
gdb:

```sh
gdb -q ./biblioteca_64
(gdb) disassemble login_user
```

El desensamblado mostró que la variable `username` vulnerable está
almacenada en `rbp-0x30` y que la dirección de retorno guardada está en
`rbp+0x8` (la posición estándar justo tras el `rbp` guardado, en la
convención x86-64 con `push %rbp; mov %rsp,%rbp`). El offset hasta la
dirección de retorno es, por tanto:

```
0x30 + 8 = 48 + 8 = 56 bytes
```

### 2.3 Verificación ejecutando el exploit, no solo leyendo código

El valor teórico se contrastó ejecutando el exploit con ambos offsets:

- Con **offset 40** (el valor que traía `exploit.py` por defecto): el
  `strcpy()` no llega a alcanzar la dirección de retorno, el login
  simplemente falla sin desbordar lo necesario, y no se llega a `win()`.
- Con **offset 56** (el valor medido con gdb): el exploit sobrescribe
  correctamente la dirección de retorno con la dirección de `win()`
  (obtenida con `nm ./biblioteca_64 | grep win`) y el programa imprime:

  ```
  [!] Ejecucion redirigida a win() -- Buffer Overflow explotado con exito.
  SSI{buffer_overflow_academico}
  ```

Este resultado (flag `SSI{buffer_overflow_academico}`) se reprodujo en
dos máquinas distintas — la sesión de revisión y la VM Xubuntu del
alumno — confirmando que el offset de 56 bytes no era un artefacto de
una compilación concreta, sino el valor correcto y estable para este
binario.

### 2.4 Lección de metodología

Este caso (offset 40 → 56) ilustra por qué la regla de "medir con gdb,
nunca asumir un valor de ejemplo o de otro binario" es necesaria incluso
cuando el BOF parece trivial: el valor de un script de referencia
genérico puede ser simplemente incorrecto para el binario concreto que
se está atacando, y solo la ejecución real (no la lectura del código
fuente) lo confirma o lo descarta sin ambigüedad.

Comando final reproducible:

```sh
python3 exploit.py --binary ./biblioteca_64 --win <addr_win> --offset 56 --bits 64
```

## 3. Parte 2 — Exploit remoto contra `telnetd4.32.bin`

El objetivo de esta parte era, a partir de un binario cerrado
proporcionado por el profesorado, llegar a ejecución de comandos a
través de una función interna (`execute_cmd`) y leer la flag del
servidor remoto (`10.6.31.40:4218`). El detalle completo, con cada
comando y su salida, está en
`Trabajo Final SSI Parte 2/ANALISIS.md`; aquí se resume la metodología y
los hallazgos clave.

### 3.1 Reconocimiento del binario y sus protecciones

```sh
file telnet.4/telnetd4.32.bin
checksec --file=telnet.4/telnetd4.32.bin
```

Resultado relevante: ELF 32-bit, Intel 80386, estáticamente enlazado,
no *stripped*; protecciones `NX enabled`, `No PIE` (base fija
`0x8048000`), `Stack: Canary found` a nivel de binario.

La ausencia de PIE es la clave que simplifica todo el exploit: las
direcciones de las funciones del propio binario (`verifyUserPass`,
`execute_cmd`) son constantes entre ejecuciones y no hace falta filtrar
ninguna dirección en tiempo de ejecución.

### 3.2 Localización de la vulnerabilidad

Al no estar *stripped*, `nm` lista los símbolos propios del reto. De
las dos funciones que leen entrada de usuario:

- `readUserPass` usa `fgets()` con tamaño acotado (`0xff` sobre un
  buffer de `0x114`): no es explotable.
- `verifyUserPass` usa `gets()` **sin límite de tamaño** sobre un
  buffer en `ebp-0x170`: cualquier contraseña más larga que ese tamaño
  desborda hacia el `ebp` guardado y la dirección de retorno.

### 3.3 El canario no cubre la función vulnerable

`checksec` informa del binario en conjunto, no función por función. Se
comprobó explícitamente si `verifyUserPass` comprueba el canario
buscando referencias al segmento `%gs` en su desensamblado
(`objdump -d --disassemble=verifyUserPass | grep "gs:"`): no apareció
ninguna. Contrastando con el resto del binario, el patrón `%gs:0x14`
solo aparece en funciones internas de glibc, nunca en el código propio
del reto. Conclusión: el canario existe en el binario (por eso lo
detecta `checksec`) pero el compilador no lo insertó en
`verifyUserPass`, por lo que el *overflow* puede llegar directamente
hasta la dirección de retorno sin necesidad de preservar ningún valor
de canario.

### 3.4 Offset medido empíricamente: 372 bytes

En vez de fiarse del cálculo teórico (`0x170` de buffer + `0x4` de
`ebp` guardado = `0x174` = 372 decimal), se midió con un patrón cíclico
de pwntools, igual que en la Parte 1:

```python
from pwn import *
pattern = cyclic(600)
```

Ejecutando el binario bajo gdb con ese patrón como contraseña, el
proceso crashea con `EIP = 0x64616173` — un fragmento del propio patrón,
no una dirección válida, lo que confirma que el control de la ejecución
ya está en manos del atacante en ese punto. Traduciendo ese valor:

```python
context.arch = 'i386'
cyclic_find(0x64616173)  # → 372
```

El valor medido (372) coincide con el teórico, pero es el medido el que
se usó en el exploit final, siguiendo la misma disciplina que en la
Parte 1: nunca dar un offset por bueno sin comprobarlo contra el binario
real.

### 3.5 El salto: `execute_cmd`

`execute_cmd` (`0x0804a052`) es una función pequeña que llama a
`system()` con una cadena fija. Calculando estáticamente (sin ejecutar
el binario, porque no hay PIE) la dirección efectiva de esa cadena a
partir del `get_pc_thunk` y los desplazamientos del desensamblado, y
leyéndola con `gdb -batch -ex "x/s <dirección>"`, se confirmó que la
cadena es `"/bin/sh "`: `execute_cmd` abre una shell que, al llegar
desde una conexión de red, queda conectada al socket del atacante.

Antes de probar nada contra el servidor remoto, se verificó en local
—con un breakpoint en `execute_cmd` bajo gdb— que el payload
(`'A' * 372 + p32(0x0804a052)`) realmente hace saltar la ejecución ahí
y dispara el `vfork` interno de `system()`.

### 3.6 Verificación contra el servidor real y la flag

Contra `10.6.31.40:4218`:

```sh
python3 exploit.py 10.6.31.40 4218 --cmd whoami --cmd id
```

```
ssi18
uid=1018(ssi18) gid=1018(ssi18) groups=1018(ssi18),100(users)
```

La ruta de la flag no era la indicada inicialmente (`/flag/flag.txt`,
inexistente); se localizó por tanteo desde la shell obtenida con
`find / -iname "flag*" 2>/dev/null`, que reveló `/flags/`, con un
fichero por usuario (`ssi01_flag.txt` … `ssi36_flag.txt`), legible solo
por su propietario. La flag obtenida para `ssi18` fue:

```
trabajo{db572e8a51665e4a3b4e7b0f06517320}
```

### 3.7 Lección de metodología

Esta parte confirma, con un caso distinto al de la Parte 1, el mismo
principio: ni el offset ni la ruta de la flag se dieron por buenos
hasta comprobarlos de forma empírica (patrón cíclico bajo gdb; `find`
real sobre el sistema de ficheros remoto), pese a que ambos tenían un
valor "razonable" asumido de partida que resultó incorrecto o
incompleto.

## 4. Parte 3 — Módulo Metasploit

**[PENDIENTE]** — Esta sección se completará cuando el módulo Ruby
(`Trabajo Final SSI Parte 3/`) esté terminado y verificado contra el
binario del profesorado con una sesión Meterpreter. Cubrirá: cómo se
generalizó la primitiva de la Parte 2 (offset 372 sobre
`verifyUserPass`, sin canario) para admitir un payload arbitrario pese
a NX; qué cadena de explotación concreta se usó para entregar el
control a un payload en memoria; y la verificación final del módulo
(`loadpath`, `check`/`exploit`, sesión obtenida).

## 5. Conclusiones

**[PENDIENTE]** — Valoración conjunta de las tres partes técnicas:
qué principios de metodología se repitieron (medir, no asumir;
verificar contra el binario/servidor real antes de dar nada por bueno),
qué protecciones estaban presentes en cada binario y cuáles resultaron
no cubrir la función vulnerable, y qué se llevaría cada miembro del
grupo del trabajo de cara a análisis de binarios futuros.
