# Makefile for badzones - Bad zone checker for zoned block devices
# SPDX-License-Identifier: GPL-2.0-or-later

# Compiler and flags
CC = gcc
CFLAGS = -O2 -Wall -Wextra -Wno-unused-parameter
LDFLAGS =

# Installation directories
PREFIX = /usr/local
BINDIR = $(PREFIX)/bin
MANDIR = $(PREFIX)/share/man/man1

# Target
TARGET = badzones
SRC = badzones.c

# Default target
all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

# Clean build artifacts
clean:
	rm -f $(TARGET)

# Install binary and man page
install: $(TARGET)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(TARGET) $(DESTDIR)$(BINDIR)/$(TARGET)
	install -d $(DESTDIR)$(MANDIR)
	install -m 644 $(TARGET).1 $(DESTDIR)$(MANDIR)/$(TARGET).1
	gzip -f $(DESTDIR)$(MANDIR)/$(TARGET).1

# Uninstall binary and man page
uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(TARGET)
	rm -f $(DESTDIR)$(MANDIR)/$(TARGET).1.gz

.PHONY: all clean install uninstall
