# Parte 3 — Módulo Metasploit (Ruby)

**Estado: pendiente.** Este documento fija el objetivo, la estructura y los
metadatos del módulo antes de escribir el exploit funcional en sí.

## Objetivo

Portar la vulnerabilidad ya explotada manualmente en la Parte 2
(`Trabajo Final SSI Parte 2/`) a un módulo de exploit de Metasploit
Framework, genérico en el payload (no limitado a `execute_cmd` /
`system("/bin/sh ")`) y verificado entregando una sesión **Meterpreter**
además de un shell de comandos simple.

Referencia técnica de la vulnerabilidad (ver `Trabajo Final SSI Parte 2/ANALISIS.md`
para el detalle completo de cómo se obtuvo cada dato):

| Dato | Valor | Procedencia |
|---|---|---|
| Binario objetivo | `telnet.4/telnetd4.32.bin` | ELF 32-bit, Intel 80386, estático, no stripped |
| Protecciones | NX activo, sin PIE (base `0x8048000`), canario global pero **ausente en la función vulnerable** | `checksec` + revisión de `%gs:` en el desensamblado |
| Función vulnerable | `verifyUserPass` (`0x08049995`) | `nm` + `objdump` |
| Primitiva | `gets()` sin límite sobre buffer `ebp-0x170` (campo contraseña) | `objdump -d --disassemble=verifyUserPass` |
| Offset hasta EIP guardado | **372 bytes** | `cyclic(600)` + `cyclic_find()` contra el binario bajo gdb |
| Dirección usada en la Parte 2 | `execute_cmd` = `0x0804a052` → `system("/bin/sh ")` | `nm`/`objdump`, válida porque no hay PIE |
| Entrada de red | Usuario (línea) + contraseña (línea, vulnerable) sobre un socket TCP, puerto por defecto `4218` en el entorno del profesorado | Observación del protocolo del binario |

Para el módulo Metasploit, en vez de saltar siempre a `execute_cmd`
(que da una shell fija sin stager), el objetivo es construir la pila de
forma que el salto vaya a un **gadget / dirección que permita ejecutar un
payload arbitrario de Metasploit** (p. ej. una cadena de salto a una zona
de memoria controlada con el payload, o un pequeño ROP si hiciera falta
para marcar esa zona como ejecutable pese a NX). Esa cadena de explotación
es la parte que queda pendiente de desarrollar (ver nota más abajo).

## Estructura estándar de un módulo de exploit en Metasploit

Metasploit espera los módulos de exploit bajo `modules/exploits/<categoría>/`
dentro del árbol de la instalación (o de un módulo cargado por ruta con
`loadpath` / colocado en `~/.msf4/modules/exploits/...` para desarrollo
local, que es como se probará este módulo sin tocar la instalación del
sistema). Para este objetivo, la ruta natural es:

```
modules/exploits/linux/misc/<nombre_del_modulo>.rb
```

- `linux/`: plataforma del objetivo (el binario es un ELF de Linux).
- `misc/`: categoría cuando el servicio no encaja en una categoría más
  específica de Metasploit (no es `ftp`, `smb`, `http`, etc.); es la
  habitual para protocolos de reto/CTF a medida como este.

Durante el desarrollo, el módulo se cargará desde esta misma carpeta del
repo con:

```
msf6 > loadpath "Trabajo Final SSI Parte 3"
```

y, una vez estable, se copiará (o se enlazará) a
`~/.msf4/modules/exploits/linux/misc/` para uso normal sin `loadpath`
explícito en cada sesión.

## Metadatos previstos (`initialize`)

Esqueleto de los campos estándar de un módulo `Msf::Exploit::Remote`,
sin la lógica de explotación todavía:

```ruby
class MetasploitModule < Msf::Exploit::Remote
  Rank = NormalRanking

  include Msf::Exploit::Remote::Tcp

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'telnetd4.32 verifyUserPass Buffer Overflow',
        'Description' => %q{
          El servicio de autenticación `telnetd4.32.bin` (binario docente de la
          asignatura SSI, grupo SSI18) contiene un buffer de pila sin límite de
          tamaño en la función `verifyUserPass`, alcanzado mediante `gets()`
          sobre el campo de contraseña. Al no estar protegida por el canario
          de pila del binario, una contraseña de más de 372 bytes sobrescribe
          la dirección de retorno guardada, permitiendo redirigir la
          ejecución y, con este módulo, entregar un payload arbitrario de
          Metasploit (p. ej. una sesión Meterpreter) en vez de limitarse a
          invocar una shell fija.
        },
        'Author' => [
          'Jon Guardia' # exploit original (Parte 2) y módulo Metasploit (Parte 3)
        ],
        'References' => [
          # Pendiente: añadir referencia interna a la asignatura/enunciado
          # y, si procede, un CVE/EDB-ID si en algún momento se asigna uno
          # (binario docente, no es software público con CVE real).
          ['URL', 'https://github.com/Jonguardia/Trabajo-Seguridad-SSI18']
        ],
        'DisclosureDate' => '2026-XX-XX', # fecha de entrega de la Parte 2
        'License' => MSF_LICENSE,
        'Platform' => 'linux',
        'Arch' => ARCH_X86, # binario de 32 bits
        'Privileged' => false,
        'Targets' => [
          [
            'telnetd4.32.bin (sin PIE, base 0x8048000)',
            {
              # 'Ret' => 0x0804a052 # execute_cmd, como referencia/fallback;
              # el target genérico necesitará una dirección de salto distinta
              # que entregue control a una zona con el payload.
            }
          ]
        ],
        'DefaultTarget' => 0,
        'DefaultOptions' => {
          'PAYLOAD' => 'linux/x86/meterpreter/reverse_tcp',
          'RPORT' => 4218
        },
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'Reliability' => [REPEATABLE_SESSION],
          'SideEffects' => [IOC_IN_LOGS]
        }
      )
    )
  end

  # def check ... end   — pendiente: fingerprinting del servicio/banner
  # def exploit ... end — pendiente: construcción del buffer (offset 372
  #                        + cadena de salto que entregue el payload),
  #                        envío por el socket TCP y handler del payload.
end
```

Notas sobre los campos:

- **`Payload`** no se fija en un único payload cableado: se deja que el
  usuario del módulo elija cualquier payload compatible con
  `Platform => linux` / `Arch => ARCH_X86` (de ahí "genérico para
  cualquier payload" en el objetivo). `DefaultOptions['PAYLOAD']` solo
  marca una sugerencia razonable por defecto.
- **`Targets`** tiene de momento un único target porque el binario no
  tiene PIE y la base es fija (`0x8048000`); si en algún punto hiciera
  falta un segundo target (p. ej. degradado a `execute_cmd` como salida
  de emergencia sin stager), se añadiría como entrada adicional del
  array.
- **`DefaultOptions['RPORT']`** usa `4218` por ser el puerto del entorno
  de pruebas (`10.6.31.40:4218`) documentado en `CLAUDE.md`; el módulo
  debe seguir aceptando `RHOSTS`/`RPORT` como opciones normales de
  Metasploit, no cablear la IP.

## Pendiente (la parte funcional)

Lo que falta por escribir es la cadena de explotación real: cómo, con
NX activo y sin PIE, se pasa de "controlar el EIP guardado" a "el
payload de Metasploit queda en memoria ejecutable y con el flujo
apuntando a él". Puede implicar, según lo que determine el análisis:

- Un salto directo a una dirección que ya sea ejecutable y contenga (o
  permita alcanzar) el payload — p. ej. si existe algún `jmp esp` /
  equivalente utilizable en el propio binario estático.
- O una pequeña cadena ROP reutilizando funciones propias del binario
  (es estático, por lo que incluye toda la libc) para, por ejemplo,
  usar `mprotect`/`mmap` y marcar ejecutable la región donde quede el
  payload, antes de saltar a él.

Este análisis y la implementación del método `exploit` (y de `check`, si
procede) del módulo se desarrollarán en el `.rb` definitivo; cuando esté
escrito, se revisará aquí para su integración, documentación y pruebas
(`loadpath` + verificación contra el binario en `10.6.31.40:4218`, con
sesión Meterpreter como criterio de éxito).
