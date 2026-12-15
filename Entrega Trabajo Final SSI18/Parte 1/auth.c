#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "auth.h"

/* ---------------------------------------------------------------- *
 *  Persistencia de usuarios en fichero de texto "usuario:password" *
 * ---------------------------------------------------------------- */
int load_users(User *users, int *num_users, const char *filename) {
    *num_users = 0;
    FILE *f = fopen(filename, "r");
    if (!f) {
        if (errno == ENOENT) return 1;
        perror(filename);
        return 0;
    }

    char line[LINE_LEN];
    while (fgets(line, sizeof(line), f) && *num_users < MAX_USERS) {
        line[strcspn(line, "\n")] = 0;
        char *sep = strchr(line, ':');
        if (!sep) continue;
        *sep = '\0';
        strncpy(users[*num_users].username, line, sizeof(users[*num_users].username) - 1);
        users[*num_users].username[sizeof(users[*num_users].username)-1] = '\0';
        strncpy(users[*num_users].password, sep + 1, sizeof(users[*num_users].password) - 1);
        users[*num_users].password[sizeof(users[*num_users].password)-1] = '\0';
        (*num_users)++;
    }
    if (ferror(f)) {
        fprintf(stderr, "[ERROR] No se pudieron leer todos los usuarios de %s.\n", filename);
        fclose(f);
        return 0;
    }
    if (fclose(f) != 0) {
        perror(filename);
        return 0;
    }
    return 1;
}

int save_users(User *users, int num_users, const char *filename) {
    FILE *f = fopen(filename, "w");
    if (!f) {
        perror(filename);
        return 0;
    }
    int ok = 1;
    for (int i = 0; i < num_users; i++) {
        if (fprintf(f, "%s:%s\n", users[i].username, users[i].password) < 0) {
            ok = 0;
            break;
        }
    }
    if (fclose(f) != 0) ok = 0;
    if (!ok) fprintf(stderr, "[ERROR] No se pudieron guardar los usuarios en %s.\n", filename);
    return ok;
}

int find_user(User *users, int num_users, const char *username) {
    for (int i = 0; i < num_users; i++) {
        if (strcmp(users[i].username, username) == 0) return i;
    }
    return -1;
}

/* ---------------------------------------------------------------- *
 *  Registro de un nuevo usuario (entrada segura con fgets)         *
 * ---------------------------------------------------------------- */
int register_user(User *users, int *num_users, const char *filename) {
    if (*num_users >= MAX_USERS) {
        printf("[ERROR] Se ha alcanzado el limite de usuarios.\n");
        return 0;
    }

    char username[32];
    char password[32];

    printf("Nombre de usuario: ");
    fflush(stdout);
    if (!fgets(username, sizeof(username), stdin)) return 0;
    username[strcspn(username, "\n")] = 0;

    if (strlen(username) == 0) {
        printf("[ERROR] El nombre de usuario no puede estar vacio.\n");
        return 0;
    }

    if (find_user(users, *num_users, username) != -1) {
        printf("[ERROR] Ese nombre de usuario ya existe.\n");
        return 0;
    }

    printf("Contrasena: ");
    fflush(stdout);
    if (!fgets(password, sizeof(password), stdin)) return 0;
    password[strcspn(password, "\n")] = 0;

    strncpy(users[*num_users].username, username, sizeof(users[*num_users].username) - 1);
    users[*num_users].username[sizeof(users[*num_users].username)-1] = '\0';
    strncpy(users[*num_users].password, password, sizeof(users[*num_users].password) - 1);
    users[*num_users].password[sizeof(users[*num_users].password)-1] = '\0';
    (*num_users)++;

    if (!save_users(users, *num_users, filename)) {
        (*num_users)--;
        return 0;
    }
    printf("[OK] Usuario '%s' registrado correctamente.\n", username);
    return 1;
}

/* ---------------------------------------------------------------- *
 *  login_user()                                                    *
 *                                                                   *
 *  VULNERABILIDAD INTRODUCIDA DELIBERADAMENTE (practica academica): *
 *  El nombre de usuario se lee primero en un buffer "temp" de 256   *
 *  bytes y despues se copia a la variable local "username" (32     *
 *  bytes) con strcpy(), SIN comprobar la longitud. Si el dato       *
 *  introducido supera los 32 bytes se produce un desbordamiento de  *
 *  la pila (stack buffer overflow) que puede llegar a sobrescribir  *
 *  la direccion de retorno de la funcion y redirigir la ejecucion   *
 *  a la funcion win() (ver win.c), que nunca es invocada desde el   *
 *  flujo normal del programa.                                       *
 * ---------------------------------------------------------------- */
int login_user(User *users, int num_users, Session *session) {
    char username[32];
    char password[32];
    char temp[256];

    printf("Usuario: ");
    fflush(stdout);
    if (!fgets(temp, sizeof(temp), stdin)) return 0;
    temp[strcspn(temp, "\n")] = 0;

    strcpy(username, temp); /* <-- VULNERABLE: sin comprobacion de tamano */

    printf("Contrasena: ");
    fflush(stdout);
    if (!fgets(password, sizeof(password), stdin)) return 0;
    password[strcspn(password, "\n")] = 0;

    for (int i = 0; i < num_users; i++) {
        if (strcmp(users[i].username, username) == 0 &&
            strcmp(users[i].password, password) == 0) {
            session->logged_in = 1;
            strncpy(session->username, username, sizeof(session->username) - 1);
            printf("[OK] Bienvenido, %s.\n", username);
            return 1;
        }
    }

    printf("[ERROR] Usuario o contrasena incorrectos.\n");
    return 0;
}

void logout_user(Session *session) {
    session->logged_in = 0;
    session->username[0] = '\0';
    printf("[OK] Sesion cerrada correctamente.\n");
}
