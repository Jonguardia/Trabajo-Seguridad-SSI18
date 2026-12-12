#ifndef UI_H
#define UI_H

#define COLOR_RESET  "\x1b[0m"
#define COLOR_TITLE  "\x1b[1;36m"
#define COLOR_OK     "\x1b[1;32m"
#define COLOR_ERR    "\x1b[1;31m"
#define COLOR_MENU   "\x1b[1;33m"

void print_welcome(void);
void print_frame(const char *text);
int  read_menu_option(const char *prompt);
void pause_screen(void);

#endif
