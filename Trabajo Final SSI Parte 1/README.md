# Biblioteca Personal

Aplicacion C con TUI, persistencia, gestion de usuarios y libros, operaciones
de procesamiento y una vulnerabilidad deliberada en `login_user()`.

## Reproducir en 2 comandos (correccion rapida)

```sh
make 64
python3 exploit.py --binary ./biblioteca_64 --bits 64
```

El segundo comando localiza la direccion de `win()` automaticamente con `nm`
(no requiere pasos manuales adicionales) y debe terminar imprimiendo:

```
[!] Ejecucion redirigida a win() -- Buffer Overflow explotado con exito.
SSI{...}
```

Para probar la aplicacion de forma normal (TUI, usuarios, libros,
procesamiento), ejecutar simplemente `./biblioteca_64` tras compilar.

## Compilar

```sh
make 64    # arquitectura requerida (contraria al binario de 32 bits del profesorado)
make 32    # alternativa, si se necesitara
```

Los ficheros `usuarios.dat`, `libros.dat` e `informe.txt` se usan para la
persistencia. `flag.txt` debe permanecer junto al ejecutable.

## Persistencia y validacion

Si `usuarios.dat` o `libros.dat` todavia no existen, la aplicacion comienza
con la coleccion correspondiente vacia. Si un fichero existente no se puede
leer, se muestra el error y la aplicacion termina para evitar trabajar con
datos incompletos.

Los errores al guardar usuarios, libros o el informe se notifican y no se
presenta la operacion como completada. Si falla el guardado de un alta,
modificacion o eliminacion de libros, el cambio tambien se revierte en
memoria. Las entradas numericas de los menus y de los campos numericos se
validan antes de utilizarlas.

## Exploit: como funciona

La vulnerabilidad esta en `login_user()` (`auth.c`): el nombre de usuario se
lee en un buffer de 256 bytes y se copia con `strcpy()`, sin comprobar
tamano, a una variable local de 32 bytes. Un nombre de usuario de mas de 32
bytes desborda la pila y puede sobrescribir la direccion de retorno de la
funcion, redirigiendo la ejecucion a `win()` (nunca invocada desde el flujo
normal), que muestra el contenido de `flag.txt`.

Offset medido con `gdb` (`disassemble login_user`) sobre el binario real:
`username` esta en `rbp-0x30` y la direccion de retorno en `rbp+0x8`
(0x30 + 8 = **56 bytes**). Verificado ejecutando el exploit: con offset 56
se alcanza `win()`; con 40 (valor inicial, incorrecto) el login falla sin
desbordar la direccion de retorno.

Para un binario de 32 bits, repetir la misma medicion con `gdb` antes de
asumir el offset de 44 bytes que trae el script por defecto — no ha sido
verificado del mismo modo.
