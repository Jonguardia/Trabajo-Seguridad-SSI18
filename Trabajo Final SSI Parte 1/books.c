#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include "books.h"

/* -------------------- utilidades internas -------------------- */

static void read_line(char *dst, size_t size) {
    if (fgets(dst, (int)size, stdin)) {
        dst[strcspn(dst, "\n")] = 0;
    } else {
        dst[0] = 0;
    }
}

static int parse_int(const char *text, int *value) {
    errno = 0;
    char *end;
    long parsed = strtol(text, &end, 10);
    while (isspace((unsigned char)*end)) end++;
    if (errno == ERANGE || end == text || *end != '\0' ||
        parsed < INT_MIN || parsed > INT_MAX) {
        return 0;
    }
    *value = (int)parsed;
    return 1;
}

static int read_int(const char *prompt) {
    char buf[32];
    printf("%s", prompt);
    fflush(stdout);
    read_line(buf, sizeof(buf));
    int value;
    if (!parse_int(buf, &value)) {
        printf("[ERROR] Introduzca un numero entero valido.\n");
        return -1;
    }
    return value;
}

static float read_float(const char *prompt) {
    char buf[32];
    printf("%s", prompt);
    fflush(stdout);
    read_line(buf, sizeof(buf));
    errno = 0;
    char *end;
    float value = strtof(buf, &end);
    while (isspace((unsigned char)*end)) end++;
    if (errno == ERANGE || end == buf || *end != '\0' || !isfinite(value)) {
        printf("[ERROR] Introduzca un numero valido.\n");
        return -1.0f;
    }
    return value;
}

static int next_id(Book *books, int num_books) {
    int max = 0;
    for (int i = 0; i < num_books; i++) {
        if (books[i].id > max) max = books[i].id;
    }
    return max + 1;
}

static void to_lower(char *s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

/* -------------------- persistencia -------------------- */

int load_books(Book *books, int *num_books, const char *filename) {
    *num_books = 0;
    FILE *f = fopen(filename, "r");
    if (!f) {
        if (errno == ENOENT) return 1;
        perror(filename);
        return 0;
    }

    char line[LINE_LEN];
    while (fgets(line, sizeof(line), f) && *num_books < MAX_BOOKS) {
        line[strcspn(line, "\n")] = 0;
        Book b;
        memset(&b, 0, sizeof(b));

        char *tok;
        char *rest = line;

        char *saveptr = NULL;
#ifdef _WIN32
        tok = strtok_s(rest, "|", &saveptr); if (!tok) continue; b.id = atoi(tok);
        tok = strtok_s(NULL, "|", &saveptr); if (!tok) continue; strncpy(b.title, tok, sizeof(b.title) - 1); b.title[sizeof(b.title)-1] = '\0';
        tok = strtok_s(NULL, "|", &saveptr); if (!tok) continue; strncpy(b.author, tok, sizeof(b.author) - 1); b.author[sizeof(b.author)-1] = '\0';
        tok = strtok_s(NULL, "|", &saveptr); if (!tok) continue; strncpy(b.genre, tok, sizeof(b.genre) - 1); b.genre[sizeof(b.genre)-1] = '\0';
        tok = strtok_s(NULL, "|", &saveptr); if (!tok) continue; b.year = atoi(tok);
        tok = strtok_s(NULL, "|", &saveptr); if (!tok) continue; b.rating = (float)atof(tok);
        tok = strtok_s(NULL, "|", &saveptr); if (!tok) continue; b.available = atoi(tok);
#else
        tok = strtok_r(rest, "|", &saveptr); if (!tok) continue; b.id = atoi(tok);
        tok = strtok_r(NULL, "|", &saveptr); if (!tok) continue; strncpy(b.title, tok, sizeof(b.title) - 1); b.title[sizeof(b.title)-1] = '\0';
        tok = strtok_r(NULL, "|", &saveptr); if (!tok) continue; strncpy(b.author, tok, sizeof(b.author) - 1); b.author[sizeof(b.author)-1] = '\0';
        tok = strtok_r(NULL, "|", &saveptr); if (!tok) continue; strncpy(b.genre, tok, sizeof(b.genre) - 1); b.genre[sizeof(b.genre)-1] = '\0';
        tok = strtok_r(NULL, "|", &saveptr); if (!tok) continue; b.year = atoi(tok);
        tok = strtok_r(NULL, "|", &saveptr); if (!tok) continue; b.rating = (float)atof(tok);
        tok = strtok_r(NULL, "|", &saveptr); if (!tok) continue; b.available = atoi(tok);
#endif

        books[*num_books] = b;
        (*num_books)++;
    }
    if (ferror(f)) {
        fprintf(stderr, "[ERROR] No se pudieron leer todos los libros de %s.\n", filename);
        fclose(f);
        return 0;
    }
    if (fclose(f) != 0) {
        perror(filename);
        return 0;
    }
    return 1;
}

int save_books(Book *books, int num_books, const char *filename) {
    FILE *f = fopen(filename, "w");
    if (!f) {
        perror(filename);
        return 0;
    }
    int ok = 1;
    for (int i = 0; i < num_books; i++) {
        if (fprintf(f, "%d|%s|%s|%s|%d|%.2f|%d\n",
                    books[i].id, books[i].title, books[i].author,
                    books[i].genre, books[i].year, books[i].rating,
                    books[i].available) < 0) {
            ok = 0;
            break;
        }
    }
    if (fclose(f) != 0) ok = 0;
    if (!ok) fprintf(stderr, "[ERROR] No se pudieron guardar los libros en %s.\n", filename);
    return ok;
}

/* -------------------- CRUD -------------------- */

int add_book(Book *books, int *num_books, const char *filename) {
    if (*num_books >= MAX_BOOKS) {
        printf("[ERROR] Se ha alcanzado el limite de libros.\n");
        return 0;
    }

    Book b;
    memset(&b, 0, sizeof(b));
    b.id = next_id(books, *num_books);

    printf("Titulo: ");
    fflush(stdout);
    read_line(b.title, sizeof(b.title));
    if (strlen(b.title) == 0) {
        printf("[ERROR] El titulo no puede estar vacio.\n");
        return 0;
    }

    printf("Autor: ");
    fflush(stdout);
    read_line(b.author, sizeof(b.author));

    printf("Genero: ");
    fflush(stdout);
    read_line(b.genre, sizeof(b.genre));

    b.year = read_int("Anio de publicacion: ");
    if (b.year < 0 || b.year > 2100) {
        printf("[ERROR] Anio no valido.\n");
        return 0;
    }

    b.rating = read_float("Valoracion (0.0 - 5.0): ");
    if (!isfinite(b.rating) || b.rating < 0.0f || b.rating > 5.0f) {
        printf("[ERROR] La valoracion debe estar entre 0.0 y 5.0.\n");
        return 0;
    }

    b.available = 1;

    books[*num_books] = b;
    (*num_books)++;
    if (!save_books(books, *num_books, filename)) {
        (*num_books)--;
        return 0;
    }
    printf("[OK] Libro anadido con id %d.\n", b.id);
    return 1;
}

static void print_book(const Book *b) {
    printf("  #%-4d %-30s %-20s %-12s %-6d %.1f  %s\n",
           b->id, b->title, b->author, b->genre, b->year, b->rating,
           b->available ? "Disponible" : "Prestado");
}

void list_books(Book *books, int num_books) {
    if (num_books == 0) {
        printf("No hay libros registrados todavia.\n");
        return;
    }
    printf("  %-5s %-30s %-20s %-12s %-6s %-5s %s\n",
           "ID", "Titulo", "Autor", "Genero", "Anio", "Nota", "Estado");
    for (int i = 0; i < num_books; i++) print_book(&books[i]);
}

static int find_index_by_id(Book *books, int num_books, int id) {
    for (int i = 0; i < num_books; i++) if (books[i].id == id) return i;
    return -1;
}

void search_books(Book *books, int num_books) {
    printf("Buscar por: 1) Titulo  2) Autor  3) Genero  4) Anio\n");
    int opt = read_int("Opcion: ");
    char term[64];
    int found = 0;

    if (opt == 4) {
        int year = read_int("Anio: ");
        for (int i = 0; i < num_books; i++) {
            if (books[i].year == year) { print_book(&books[i]); found = 1; }
        }
    } else if (opt >= 1 && opt <= 3) {
        printf("Texto a buscar: ");
        fflush(stdout);
        read_line(term, sizeof(term));
        to_lower(term);

        for (int i = 0; i < num_books; i++) {
            char field[64];
            if (opt == 1) strncpy(field, books[i].title, sizeof(field) - 1);
            else if (opt == 2) strncpy(field, books[i].author, sizeof(field) - 1);
            else strncpy(field, books[i].genre, sizeof(field) - 1);
            field[sizeof(field) - 1] = 0;
            to_lower(field);

            if (strstr(field, term) != NULL) { print_book(&books[i]); found = 1; }
        }
    } else {
        printf("[ERROR] Opcion no valida.\n");
        return;
    }

    if (!found) printf("No se encontraron coincidencias.\n");
}

int modify_book(Book *books, int num_books, const char *filename) {
    int id = read_int("ID del libro a modificar: ");
    int idx = find_index_by_id(books, num_books, id);
    if (idx == -1) {
        printf("[ERROR] No existe ningun libro con ese ID.\n");
        return 0;
    }

    Book previous = books[idx];
    printf("Deje en blanco para no modificar un campo.\n");

    char buf[64];
    printf("Nuevo titulo [%s]: ", books[idx].title);
    fflush(stdout);
    read_line(buf, sizeof(buf));
    if (strlen(buf) > 0) strncpy(books[idx].title, buf, sizeof(books[idx].title) - 1);

    printf("Nuevo autor [%s]: ", books[idx].author);
    fflush(stdout);
    read_line(buf, sizeof(buf));
    if (strlen(buf) > 0) strncpy(books[idx].author, buf, sizeof(books[idx].author) - 1);

    printf("Disponibilidad actual (%s). 1=Disponible 0=Prestado, blanco=no cambiar: ",
           books[idx].available ? "Disponible" : "Prestado");
    fflush(stdout);
    read_line(buf, sizeof(buf));
    if (strlen(buf) > 0) {
        int available;
        if (!parse_int(buf, &available) || (available != 0 && available != 1)) {
            books[idx] = previous;
            printf("[ERROR] La disponibilidad debe ser 0 o 1.\n");
            return 0;
        }
        books[idx].available = available;
    }

    if (!save_books(books, num_books, filename)) {
        books[idx] = previous;
        return 0;
    }
    printf("[OK] Libro actualizado.\n");
    return 1;
}

int delete_book(Book *books, int *num_books, const char *filename) {
    int id = read_int("ID del libro a eliminar: ");
    int idx = find_index_by_id(books, *num_books, id);
    if (idx == -1) {
        printf("[ERROR] No existe ningun libro con ese ID.\n");
        return 0;
    }

    Book removed = books[idx];
    int old_num_books = *num_books;
    for (int i = idx; i < old_num_books - 1; i++) books[i] = books[i + 1];
    (*num_books)--;

    if (!save_books(books, *num_books, filename)) {
        for (int i = old_num_books - 1; i > idx; i--) books[i] = books[i - 1];
        books[idx] = removed;
        *num_books = old_num_books;
        return 0;
    }
    printf("[OK] Libro eliminado.\n");
    return 1;
}

/* -------------------- procesamiento de informacion -------------------- */

static int cmp_year;
static void sort_by(Book *books, int num_books, int by_rating) {
    /* ordenacion por burbuja: suficiente para el tamano de la coleccion */
    for (int i = 0; i < num_books - 1; i++) {
        for (int j = 0; j < num_books - 1 - i; j++) {
            int swap;
            if (by_rating) swap = books[j].rating < books[j + 1].rating;
            else swap = books[j].year > books[j + 1].year;
            if (swap) {
                Book tmp = books[j];
                books[j] = books[j + 1];
                books[j + 1] = tmp;
            }
        }
    }
    (void)cmp_year;
}

void sort_books_menu(Book *books, int num_books) {
    if (num_books == 0) { printf("No hay libros que ordenar.\n"); return; }
    printf("Ordenar por: 1) Anio (ascendente)  2) Valoracion (descendente)\n");
    int opt = read_int("Opcion: ");
    if (opt == 1) sort_by(books, num_books, 0);
    else if (opt == 2) sort_by(books, num_books, 1);
    else { printf("[ERROR] Opcion no valida.\n"); return; }
    list_books(books, num_books);
}

void filter_by_genre(Book *books, int num_books) {
    if (num_books == 0) { printf("No hay libros registrados.\n"); return; }
    char genre[32];
    printf("Genero a filtrar: ");
    fflush(stdout);
    read_line(genre, sizeof(genre));
    to_lower(genre);

    int found = 0;
    for (int i = 0; i < num_books; i++) {
        char g[32];
        strncpy(g, books[i].genre, sizeof(g) - 1);
        g[sizeof(g) - 1] = 0;
        to_lower(g);
        if (strstr(g, genre) != NULL) { print_book(&books[i]); found = 1; }
    }
    if (!found) printf("No hay libros de ese genero.\n");
}

void show_stats(Book *books, int num_books) {
    if (num_books == 0) { printf("No hay libros registrados.\n"); return; }

    float sum_rating = 0;
    int min_year = books[0].year, max_year = books[0].year;
    int loaned = 0;

    for (int i = 0; i < num_books; i++) {
        sum_rating += books[i].rating;
        if (books[i].year < min_year) min_year = books[i].year;
        if (books[i].year > max_year) max_year = books[i].year;
        if (!books[i].available) loaned++;
    }

    printf("---- Estadisticas de la biblioteca ----\n");
    printf("Total de libros       : %d\n", num_books);
    printf("Valoracion media      : %.2f / 5.0\n", sum_rating / num_books);
    printf("Anio mas antiguo      : %d\n", min_year);
    printf("Anio mas reciente     : %d\n", max_year);
    printf("Libros prestados      : %d\n", loaned);
    printf("Libros disponibles    : %d\n", num_books - loaned);
}

void generate_report(Book *books, int num_books, const char *session_user) {
    FILE *f = fopen("informe.txt", "w");
    if (!f) {
        perror("informe.txt");
        return;
    }
    int ok = fprintf(f, "Informe generado por: %s\n", session_user) >= 0 &&
             fprintf(f, "Total de libros: %d\n\n", num_books) >= 0;
    for (int i = 0; i < num_books; i++) {
        if (!ok) break;
        ok = fprintf(f, "#%d - %s (%s, %d) - %s - Nota: %.1f\n",
                     books[i].id, books[i].title, books[i].author, books[i].year,
                     books[i].genre, books[i].rating) >= 0;
    }
    if (fclose(f) != 0) ok = 0;
    if (!ok) {
        fprintf(stderr, "[ERROR] No se pudo completar informe.txt.\n");
        return;
    }
    printf("[OK] Informe generado en informe.txt\n");
}
