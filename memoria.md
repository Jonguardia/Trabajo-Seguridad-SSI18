# Memoria técnica — Trabajo Final SSI18

## 1. Introducción

Este documento describe el desarrollo del trabajo final de la asignatura de
Seguridad Informática, grupo **SSI18**, que consta de cuatro partes:
desarrollo de una aplicación C con una vulnerabilidad Buffer Overflow
deliberada (Parte 1), explotación remota del binario proporcionado por el
profesorado (Parte 2), desarrollo de un módulo de Metasploit (Parte 3) y la
presente memoria (Parte 4). Se detalla la metodología de análisis seguida,
los problemas encontrados y las decisiones técnicas adoptadas en cada fase
completada.

## 2. Parte 1 — Aplicación C con vulnerabilidad deliberada

### 2.1. Descripción de la aplicación

Se desarrolló una aplicación de gestión de biblioteca personal (`biblioteca_64`)
con interfaz de texto (TUI), gestión de usuarios (registro, login, logout,
control de duplicados) y gestión de libros (alta, baja, modificación,
búsqueda, listado), con persistencia en ficheros (`usuarios.dat`,
`libros.dat`) y procesamiento de información (ordenación, estadísticas,
generación de informes). El binario del profesorado es de 32 bits, por lo
que, según el enunciado, la aplicación propia debía compilarse en 64 bits
(arquitectura contraria); así se hizo.

### 2.2. Vulnerabilidad introducida

La vulnerabilidad se introdujo deliberadamente en `login_user()` (`auth.c`):
el nombre de usuario se lee en un buffer de 256 bytes y se copia con
`strcpy()`, sin comprobación de tamaño, a una variable local `char[32]`. Un
nombre de usuario suficientemente largo desborda la pila y puede sobrescribir
la dirección de retorno de la función, redirigiendo la ejecución a `win()` —
una función presente en el binario pero nunca invocada desde el flujo normal
del programa, que se limita a mostrar el contenido de `flag.txt`.

### 2.3. Metodología de análisis y hallazgo del offset

En vez de asumir el offset de ejemplo que traía inicialmente el script de
explotación (40 bytes), se midió el offset real con `gdb`:

- Se desensambló `login_user()` (`disassemble login_user`) para localizar la
  posición relativa del buffer vulnerable y de la dirección de retorno
  guardada.
- Se confirmó que la variable `username` vulnerable se ubica en `rbp-0x30` y
  la dirección de retorno en `rbp+0x8`, lo que da un offset real de
  `0x30 + 0x8 = 56` bytes, no 40.
- Se verificó ejecutando el exploit real: con offset 56 se alcanza `win()`
  correctamente; con el valor por defecto de 40 el login simplemente falla,
  sin llegar a desbordar la dirección de retorno.

Este hallazgo (40 → 56) se documentó como ejemplo de metodología: **no debe
asumirse ningún offset de un ejemplo o plantilla sin medirlo y verificarlo
contra el binario real**, ya que valores aparentemente razonables pueden ser
incorrectos para la disposición de pila específica de cada binario y cada
arquitectura.

### 2.4. Resultado

El exploit (`exploit.py`, usando `pwntools`) construye un payload de
relleno hasta el offset medido seguido de la dirección de `win()` (obtenida
dinámicamente con `nm`), y se verificó funcionando en dos máquinas distintas,
obteniendo la flag `SSI{buffer_overflow_academico}` en ambas ejecuciones.

## 3. Parte 2 — Exploit remoto contra el binario del profesorado

### 3.1. Identificación del binario y sus protecciones

El binario proporcionado (`telnetd4.32.bin`) se identificó como un ELF de
32 bits, arquitectura Intel 80386, enlazado estáticamente y no *stripped*
(`file`). Al no estar *stripped*, los nombres de función originales
permanecen presentes, lo que facilitó notablemente la localización de
funciones relevantes sin necesidad de identificarlas por patrones de bytes.

El análisis de protecciones con `checksec` mostró: RELRO parcial, canario de
pila presente a nivel de binario, NX activado y ausencia de PIE (base fija
`0x8048000`). Esta última característica es especialmente relevante para la
metodología, ya que al no haber aleatorización de la base del binario, las
direcciones de las funciones propias son constantes entre ejecuciones y no
dependen de factores externos, a diferencia de la pila (ver sección 3.4).

### 3.2. Localización de la vulnerabilidad

Mediante inspección de símbolos (`nm`) se obtuvo un mapa de las funciones
propias del reto, y mediante desensamblado (`objdump`) de las dos funciones
candidatas de entrada de datos de usuario se determinó que `readUserPass()`
usa `fgets()` con un tamaño acotado (sin vulnerabilidad), mientras que
`verifyUserPass()` lee la contraseña con `gets()` sobre un buffer de pila
(`ebp-0x170`) **sin ninguna comprobación de tamaño**, siendo esta la función
vulnerable.

Un punto metodológico relevante: `checksec` informó de la presencia de
canario a nivel de binario, lo cual podría haberse interpretado erróneamente
como un obstáculo. Sin embargo, `checksec` informa del binario en su
conjunto, no función por función. Se comprobó explícitamente, buscando
referencias al registro de segmento `%gs` en el desensamblado completo de
`verifyUserPass()`, que esta función en concreto no implementa la
comprobación de canario (dicha comprobación sólo aparece en funciones
internas de la biblioteca estándar, no en el código propio del reto). Esto
permitió descartar la necesidad de filtrar o reconstruir ningún valor de
canario antes de sobrescribir la dirección de retorno.

### 3.3. Medición empírica del offset

Siguiendo la misma disciplina que en la Parte 1, el offset no se calculó
únicamente de forma teórica, sino que se midió empíricamente con la utilidad
`cyclic` de `pwntools`: se generó un patrón cíclico de 600 bytes como
contraseña, se observó el valor que queda en el registro EIP en el momento
del *crash* (`0x64616173`), y mediante `cyclic_find()` se tradujo ese valor a
un offset de **372 bytes** desde el inicio del buffer de entrada hasta la
dirección de retorno guardada en pila. Este valor coincide con el cálculo
teórico a partir del tamaño del buffer (`0x170 + 0x4 = 0x174 = 372`), pero se
empleó el valor medido, no el calculado a priori, como criterio de
verificación.

### 3.4. Explotación

Al estar NX activado, no es posible ejecutar código inyectado en la pila, por
lo que la estrategia adoptada fue reutilizar código ya presente en el
binario: se identificó la función `execute_cmd` (`0x0804a052`), que invoca
directamente `system("/bin/sh ")`. Al no haber PIE, esta dirección es
constante y no requiere ninguna fuga de información previa. Antes de probar
contra el servicio remoto, se verificó en local (usando `socat` para
emular el servicio) que el flujo de ejecución efectivamente llega a
`execute_cmd`, mediante un punto de ruptura en `gdb` y observando el
`vfork()` interno que lanza la shell.

Contra el servicio remoto (`10.6.31.40:4218`) se obtuvo ejecución de comandos
como el usuario `ssi18`. La ruta de la flag indicada originalmente
(`/flag/flag.txt`) no existía en el sistema remoto; se localizó mediante
`find` desde la propia shell obtenida, encontrándose en
`/flags/ssi18_flag.txt` (con una flag por grupo, cada una accesible solo por
su usuario correspondiente).

### 3.5. Resultado

Flag obtenida y verificada: `trabajo{db572e8a51665e4a3b4e7b0f06517320}`.

## 4. Parte 3 — Módulo de Metasploit

El objetivo de esta parte es portar la vulnerabilidad de `verifyUserPass`
(Parte 2) a un módulo de Metasploit Framework en Ruby, con la diferencia
fundamental de que dicho módulo debe ser compatible con **cualquier payload**
soportado por Metasploit (no un comando fijo como en la Parte 2), y
verificarse específicamente con el payload Meterpreter.

Esto introduce un reto adicional respecto a la Parte 2: mientras que allí
bastaba con redirigir la ejecución a una función ya existente en el binario,
aquí el payload debe poder inyectarse y ejecutarse desde la zona de memoria
donde cae el buffer desbordado, lo cual se ve directamente limitado por la
protección NX del binario. Superar esa limitación de forma genérica
constituye la parte central de desarrollo de este módulo.

A fecha de esta entrega, esta parte se encuentra **en desarrollo, sin
verificación completa**. El offset de la vulnerabilidad (372 bytes) y la
ausencia de canario en `verifyUserPass` ya están confirmados a partir del
análisis de la Parte 2. El módulo Ruby con los metadatos estándar de
Metasploit (clase, plataforma, arquitectura, opciones de red) se ha creado y
carga correctamente en `msfconsole`. La parte pendiente de verificar es la
ejecución completa de un payload arbitrario sorteando NX, para lo cual se ha
explorado más de una estrategia sin llegar aún a una sesión Meterpreter
confirmada de extremo a extremo contra el binario real. Dado que el
enunciado permite entregar esta memoria describiendo únicamente las partes
realizadas, se documenta el estado honesto de esta fase en el momento de la
entrega.

## 5. Conclusiones metodológicas generales

A lo largo de las tres primeras partes se ha seguido una metodología
consistente que conviene resaltar como aprendizaje transversal:

- **No asumir valores de ejemplo o plantilla** (offsets, direcciones) sin
  medirlos directamente contra el binario real con herramientas de análisis
  dinámico (`gdb`) y verificarlos ejecutando el exploit.
- **Distinguir entre protecciones a nivel de binario y a nivel de función**:
  la presencia de un mecanismo de protección (como el canario) en el binario
  en conjunto no implica que todas sus funciones estén cubiertas por él; hay
  que comprobarlo función por función cuando sea relevante para la
  explotación.
- **Verificar en un entorno local controlado antes de atacar un objetivo
  remoto**, usando herramientas como `socat` para emular el servicio y `gdb`
  para confirmar el comportamiento esperado paso a paso.
- **Diferenciar entre reutilizar código existente y ejecutar código
  inyectado**: la dificultad de evadir una protección como NX depende
  fuertemente de si el objetivo es alcanzar una función ya presente en el
  binario o ejecutar contenido arbitrario, siendo esto último
  sustancialmente más complejo.
