#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include "ui.h"

void print_frame(const char *text) {
    size_t len = strlen(text);
    printf(COLOR_TITLE "+");
    for (size_t i = 0; i < len + 2; i++) printf("-");
    printf("+\n");
    printf("| %s |\n", text);
    printf("+");
    for (size_t i = 0; i < len + 2; i++) printf("-");
    printf("+" COLOR_RESET "\n");
}

void print_welcome(void) {
    printf(COLOR_TITLE);
    printf("============================================\n");
    printf("   BIBLIOTECA PERSONAL - Gestion de libros   \n");
    printf("============================================\n");
    printf(COLOR_RESET "\n");
    printf("Bienvenido/a. Use el menu para navegar por la aplicacion.\n\n");
}

int read_menu_option(const char *prompt) {
    char buf[16];
    printf(COLOR_MENU "%s" COLOR_RESET, prompt);
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin)) return 0;

    char *newline = strchr(buf, '\n');
    if (!newline && !feof(stdin)) {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}
        return -1;
    }

    errno = 0;
    char *end;
    long option = strtol(buf, &end, 10);
    while (isspace((unsigned char)*end)) end++;
    if (errno == ERANGE || end == buf || *end != '\0' ||
        option < INT_MIN || option > INT_MAX) {
        return -1;
    }
    return (int)option;
}

void pause_screen(void) {
    printf("\n(pulse ENTER para continuar...)");
    fflush(stdout);
    getchar();
}
