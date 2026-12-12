#include <stdio.h>

/*
 * win()
 *
 * Esta funcion NUNCA es llamada desde el flujo normal del programa.
 * Solo forma parte del conjunto de funciones compiladas dentro del
 * binario. El objetivo del exploit es redirigir la ejecucion hasta
 * aqui aprovechando el desbordamiento de pila de login_user()
 * (ver auth.c).
 *
 * __attribute__((used)) evita que el compilador la elimine por no
 * tener referencias, incluso compilando con optimizaciones.
 */
__attribute__((used))
void win(void) {
    FILE *f = fopen("./flag.txt", "r");
    char buf[256];

    printf("\n[!] Ejecucion redirigida a win() -- Buffer Overflow explotado con exito.\n");
    fflush(stdout);

    if (!f) {
        printf("[ERROR] No se pudo abrir ./flag.txt\n");
        fflush(stdout);
        return;
    }

    while (fgets(buf, sizeof(buf), f)) {
        printf("%s", buf);
        fflush(stdout);
    }
    fclose(f);
}
