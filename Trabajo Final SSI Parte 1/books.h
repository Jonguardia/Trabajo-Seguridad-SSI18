#ifndef BOOKS_H
#define BOOKS_H

#include "common.h"

int  load_books(Book *books, int *num_books, const char *filename);
int  save_books(Book *books, int num_books, const char *filename);

int  add_book(Book *books, int *num_books, const char *filename);
void list_books(Book *books, int num_books);
void search_books(Book *books, int num_books);
int  modify_book(Book *books, int num_books, const char *filename);
int  delete_book(Book *books, int *num_books, const char *filename);

/* Procesamiento de informacion (>= 3 operaciones) */
void sort_books_menu(Book *books, int num_books);
void filter_by_genre(Book *books, int num_books);
void show_stats(Book *books, int num_books);
void generate_report(Book *books, int num_books, const char *session_user);

#endif
