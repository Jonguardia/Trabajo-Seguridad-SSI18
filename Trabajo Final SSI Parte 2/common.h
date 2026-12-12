#ifndef COMMON_H
#define COMMON_H

#define MAX_USERS   50
#define MAX_BOOKS   200
#define LINE_LEN    512
#define USERS_FILE  "usuarios.dat"
#define BOOKS_FILE  "libros.dat"

typedef struct {
    char username[32];
    char password[32];
} User;

typedef struct {
    int  logged_in;
    char username[32];
} Session;

typedef struct {
    int   id;
    char  title[64];
    char  author[64];
    char  genre[32];
    int   year;
    float rating;     /* 0.0 - 5.0 */
    int   available;  /* 1 = disponible, 0 = prestado */
} Book;

#endif
