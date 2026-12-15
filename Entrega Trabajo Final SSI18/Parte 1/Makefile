CC := gcc
CFLAGS := -O0 -g -Wall -Wextra -fno-stack-protector -fno-pie -no-pie -D_FORTIFY_SOURCE=0
TARGET := biblioteca
SOURCES := main.c auth.c books.c ui.c win.c

.PHONY: all run clean 32 64

all: 64

64:
	$(CC) $(CFLAGS) -m64 $(SOURCES) -o $(TARGET)_64

32:
	$(CC) $(CFLAGS) -m32 $(SOURCES) -o $(TARGET)_32

clean:
	rm -f $(TARGET)_32 $(TARGET)_64
