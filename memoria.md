# Memoria técnica — Trabajo Final SSI (grupo SSI18)

**Autores:** Jon Guardia Arriazu, David Álvaro Fernández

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
alumno — confirmando que el offset de 56 bytes era el valor correcto y
estable para este binario, y no un artefacto de una compilación
concreta. El caso ilustra por qué conviene medir con gdb en vez de
asumir el valor de un script de referencia genérico, incluso cuando el
BOF parece trivial.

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

Como en la Parte 1, ni el offset ni la ruta de la flag se dieron por
buenos hasta comprobarlos de forma empírica, pese a que ambos tenían un
valor "razonable" asumido de partida que resultó incorrecto o
incompleto.

## 4. Parte 3 — Módulo Metasploit

El objetivo de esta parte es portar la vulnerabilidad de
`verifyUserPass` (Parte 2) a un módulo de Metasploit Framework en Ruby,
con una diferencia fundamental respecto a la Parte 2: el módulo debe
ser compatible con **cualquier payload** soportado por Metasploit (no
un comando fijo como `execute_cmd`), y verificarse específicamente con
el payload Meterpreter.

Esto introduce un reto adicional: mientras que en la Parte 2 bastaba
con redirigir la ejecución a una función ya existente en el binario,
aquí el payload debe poder inyectarse y ejecutarse desde la zona de
memoria donde cae el buffer desbordado, lo cual choca directamente con
la protección **NX** del binario (confirmada en la sección 3.1).
Superar esa limitación de forma genérica constituye el núcleo de
desarrollo de este módulo.

### 4.1 Estrategia: ret2libc reutilizando funciones del propio binario

Al ser el binario estático, sus propias `mprotect()` y `gets()` están
garantizadas en el ejecutable, sin depender de una `libc.so` externa
sujeta a ASLR. Esto permite una cadena **ret2libc** sin necesidad de
ROP con syscalls crudas (se comprobó con `objdump` que el binario no
contiene gadgets `int 0x80 ; ret` ni `sysenter` independientes, lo que
descartó esa vía):

1. El overflow redirige la ejecución a `mprotect()` (`0x08073150`),
   marcando como RWX una página fija dentro de `.bss`
   (`0x08110000`, constante por no haber PIE).
2. Un gadget ya existente en el binario, `add esp, 0xc ; ret`
   (`0x08072dfc`, localizado dentro de `__get_nprocs+0x1c`), limpia los
   tres argumentos de `mprotect` de la pila.
3. La ejecución continúa hacia una **segunda llamada a `gets()`**
   (`0x0805b940`), cuyo buffer de destino es esa misma página RWX.
4. El "retorno" falso de esa segunda `gets()` es la propia dirección de
   la página: en cuanto `gets()` termina de leer la línea con el
   payload real de Metasploit, la ejecución salta directamente a él.

Todas las direcciones se verificaron contra el binario real con `nm` y
`objdump`, nunca se asumieron.

### 4.2 Problemas encontrados durante el desarrollo

**Desplazamiento de `%esp` por el vDSO.** Las primeras versiones
encadenaban dos llamadas vía vDSO (`mprotect` + `read` crudo), y el
desplazamiento de pila que introduce `call *%gs:0x10` en ambas rompía
los argumentos de la segunda. Se resolvió reduciendo a una sola llamada
vía vDSO (`mprotect`) y sustituyendo la segunda por `gets()`, que no
sufre ese problema.

**Dos falsas pistas al depurar con gdb.** Al enganchar gdb al proceso,
la ejecución quedó señalada como `shell ()`, interpretado al principio
como que el payload había alcanzado `/bin/sh`; `nm` reveló que es solo
una variable global del binario original que cae cerca de la página
RWX elegida, pura coincidencia de nombre. Y un breakpoint puesto
exactamente en la dirección donde `gets()` escribe el payload nunca se
disparaba, porque el propio payload sobrescribe el byte del breakpoint
antes de que la CPU llegue a ejecutarlo. Ninguna de las dos cosas era
indicio de un fallo real en la cadena de explotación.

**`socat` mata el proceso al cerrar la conexión original (el hallazgo
principal).** En local, la sesión de Metasploit se abría y se cerraba
de inmediato (`session N closed` sin `opened` previo), pese a que la
cadena ROP y el salto al payload eran correctos (confirmado con gdb).
La causa: `socat TCP-LISTEN:...,fork EXEC:...` termina el proceso hijo
con `SIGTERM` en cuanto la conexión TCP original se cierra, **aunque
ese proceso ya haya abierto su propia conexión de vuelta** vía el
payload. El log de `socat` lo refleja (`waitpid(): child ... exited
with status 154/10`, códigos no nulos típicos de terminación por
señal). Solución: activar `PrependFork` en el módulo
(`DefaultOptions => { 'PrependFork' => true }`), que hace que el
payload ejecute su propio `fork()` antes de arrancar, dejando la sesión
real en un proceso hijo inmune a esa limpieza de `socat`. Contra el
servidor real del profesorado no debería darse (no hay un supervisor
de ese tipo), pero se deja activada por robustez.

### 4.3 Verificación

Con el módulo cargado (`search ssi18` lo localiza como
`exploit/linux/misc/ssi18_telnetd_bof`, `Check: Yes`) y `socat`
simulando el servicio en local, se probó con dos payloads distintos:

- `linux/x86/shell_reverse_tcp`: sesión de shell abierta y funcional,
  confirmado con `id`, `whoami` y `uname -a` ejecutados en el proceso
  remoto.
- `linux/x86/meterpreter/reverse_tcp`: sesión Meterpreter abierta,
  confirmado con `sysinfo`, `getuid`, y una shell interactiva adicional
  (`shell` dentro de la sesión Meterpreter) funcionando con normalidad.

Con esto queda cumplido el requisito del enunciado de que el módulo sea
compatible con cualquier payload y se verifique, al menos, con
Meterpreter. Queda pendiente, por disponibilidad de tiempo y de acceso
de red, validar el módulo en una instalación de Metasploit limpia
(distinta de este entorno de desarrollo) y contra el servidor remoto
real del profesorado.

## 5. Conclusiones

A lo largo de las partes completadas se ha seguido una metodología
consistente, que es en sí misma uno de los aprendizajes centrales del
trabajo:

- **No asumir valores de ejemplo o plantilla** (offsets, direcciones)
  sin medirlos con herramientas de análisis dinámico (`gdb`, patrones
  cíclicos de `pwntools`) y verificarlos ejecutando el exploit completo.
  El caso del offset 40 → 56 en la Parte 1 es el ejemplo más claro.
- **Distinguir protecciones a nivel de binario y a nivel de función**:
  `checksec` detectó canario en ambos binarios, pero solo comprobando
  función por función (`%gs:0x14` en el desensamblado) se sabe si
  protege realmente el punto que se va a explotar.
- **Diferenciar reutilizar código existente de ejecutar código
  inyectado**: alcanzar una función ya presente en el binario (Parte 2)
  es mucho más simple que sortear NX para ejecutar un payload arbitrario
  (Parte 3, resuelto con una cadena ret2libc que marca memoria propia
  como ejecutable).
- **No confundir el entorno de pruebas con el objetivo real, ni fiarse
  de una herramienta de depuración sin contrastarla**: el problema que
  más costó resolver en la Parte 3 no era el exploit, sino que `socat`
  terminaba el proceso explotado por un motivo ajeno a la vulnerabilidad
  (sección 4.2); y una etiqueta de símbolo de gdb resultó ser una
  coincidencia, no el resultado esperado. Ninguna de las dos cosas se
  descubrió leyendo código, sino aislando la variable con gdb y
  contrastando con `nm`.

Como valoración de grupo, el ejercicio ha sido útil para distinguir
entre "parece que funciona" y "está verificado", incluso cuando una
observación aparentemente concluyente resultó engañosa hasta
investigarla hasta el final. Medir siempre contra el binario y el
servidor reales es el principal aprendizaje del trabajo.
