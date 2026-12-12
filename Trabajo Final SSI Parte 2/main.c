#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "auth.h"
#include "books.h"
#include "ui.h"

static void menu_usuarios(User *users, int *num_users, Session *session) {
    int opt;
    do {
        printf("\n--- Gestion de usuarios ---\n");
        printf("1. Registrarse\n");
        printf("2. Iniciar sesion\n");
        printf("3. Cerrar sesion\n");
        printf("0. Volver\n");
        opt = read_menu_option("Opcion: ");

        switch (opt) {
            case 1: register_user(users, num_users, USERS_FILE); break;
            case 2: login_user(users, *num_users, session); break;
            case 3: logout_user(session); break;
            case 0: break;
            default: printf(COLOR_ERR "[ERROR] Opcion no valida.\n" COLOR_RESET); break;
        }
    } while (opt != 0);
}

static void menu_datos(Book *books, int *num_books, Session *session) {
    int opt;
    do {
        printf("\n--- Gestion de libros ---\n");
        printf("1. Anadir libro\n");
        printf("2. Listar libros\n");
        printf("3. Buscar libro\n");
        printf("4. Modificar libro\n");
        printf("5. Eliminar libro\n");
        printf("0. Volver\n");
        opt = read_menu_option("Opcion: ");

        if (!session->logged_in && opt != 0 && opt != 2) {
            printf(COLOR_ERR "[ERROR] Debe iniciar sesion para esta operacion.\n" COLOR_RESET);
            continue;
        }

        switch (opt) {
            case 1: add_book(books, num_books, BOOKS_FILE); break;
            case 2: list_books(books, *num_books); break;
            case 3: search_books(books, *num_books); break;
            case 4: modify_book(books, *num_books, BOOKS_FILE); break;
            case 5: delete_book(books, num_books, BOOKS_FILE); break;
            case 0: break;
            default: printf(COLOR_ERR "[ERROR] Opcion no valida.\n" COLOR_RESET); break;
        }
    } while (opt != 0);
}

static void menu_procesamiento(Book *books, int num_books, Session *session) {
    int opt;
    do {
        printf("\n--- Procesamiento de informacion ---\n");
        printf("1. Ordenar libros\n");
        printf("2. Filtrar por genero\n");
        printf("3. Ver estadisticas\n");
        printf("4. Generar informe\n");
        printf("0. Volver\n");
        opt = read_menu_option("Opcion: ");

        switch (opt) {
            case 1: sort_books_menu(books, num_books); break;
            case 2: filter_by_genre(books, num_books); break;
            case 3: show_stats(books, num_books); break;
            case 4:
                generate_report(books, num_books,
                                 session->logged_in ? session->username : "anonimo");
                break;
            case 0: break;
            default: printf(COLOR_ERR "[ERROR] Opcion no valida.\n" COLOR_RESET); break;
        }
    } while (opt != 0);
}

int main(void) {
    static User  users[MAX_USERS];
    static Book  books[MAX_BOOKS];
    int num_users = 0, num_books = 0;
    Session session = {0, ""};

    if (!load_users(users, &num_users, USERS_FILE) ||
        !load_books(books, &num_books, BOOKS_FILE)) {
        fprintf(stderr, "[ERROR] No se pudo cargar el almacenamiento. La aplicacion se cerrara.\n");
        return EXIT_FAILURE;
    }

    print_welcome();

    int opt;
    do {
        printf("\n");
        print_frame("MENU PRINCIPAL");
        printf("1. Gestion de usuarios\n");
        printf("2. Gestion de libros\n");
        printf("3. Procesamiento de informacion\n");
        printf("4. Estado de la sesion\n");
        printf("0. Salir\n");
        opt = read_menu_option("Opcion: ");

        switch (opt) {
            case 1: menu_usuarios(users, &num_users, &session); break;
            case 2: menu_datos(books, &num_books, &session); break;
            case 3: menu_procesamiento(books, num_books, &session); break;
            case 4:
                if (session.logged_in)
                    printf(COLOR_OK "Sesion activa: %s\n" COLOR_RESET, session.username);
                else
                    printf("No hay ninguna sesion activa.\n");
                break;
            case 0:
                printf("Hasta pronto.\n");
                break;
            default:
                printf(COLOR_ERR "[ERROR] Opcion no valida.\n" COLOR_RESET);
        }
    } while (opt != 0);

    return 0;
}
