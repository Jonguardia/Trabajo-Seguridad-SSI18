# Biblioteca Personal

Aplicacion C con TUI, persistencia, gestion de usuarios y libros, operaciones
de procesamiento y una vulnerabilidad deliberada en `login_user()`.

## Compilar

Linux:

```sh
make
```

Para seleccionar una arquitectura:

```sh
make 64
make 32
```

En Windows con MSYS2 se puede compilar con el mismo Makefile o con GCC:

```sh
gcc -O0 -g -fno-stack-protector -fno-pie -no-pie -m64 \
  main.c auth.c books.c ui.c win.c -o biblioteca_64.exe
```

## Ejecutar

```sh
./biblioteca_64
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

## Exploit

El exploit local obtiene `win` automaticamente si `nm` esta disponible:

```sh
python3 exploit.py --binary ./biblioteca_64 --bits 64
python3 exploit.py --binary ./biblioteca_32 --bits 32
```

Para un servicio remoto:

```sh
python3 exploit.py --host 10.6.31.40 --port 4201 --win 0x401xxx --offset 56 --bits 64
```

El valor de `--win` debe corresponder a la direccion real de `win()` en el
objetivo. `--offset` permite ajustar el desplazamiento exacto obtenido con
desensamblado o un ciclo cíclico.

El offset de 56 bytes para 64 bits fue medido con `gdb` (`disassemble
login_user`) sobre el binario real: `username` esta en `rbp-0x30` y la
direccion de retorno en `rbp+0x8` (0x30 + 8 = 56). Verificado ejecutando
el exploit contra `./biblioteca_64`: con offset 56 se alcanza `win()` y
se vuelca la flag; con offset 40 (el valor que traia por defecto el
script) el login simplemente falla sin desbordar la direccion de retorno.
