#ifndef AUTH_H
#define AUTH_H

#include "common.h"

int  load_users(User *users, int *num_users, const char *filename);
int  save_users(User *users, int num_users, const char *filename);
int  find_user(User *users, int num_users, const char *username);
int  register_user(User *users, int *num_users, const char *filename);
int  login_user(User *users, int num_users, Session *session);
void logout_user(Session *session);

#endif
