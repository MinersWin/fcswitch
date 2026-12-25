# Copyright (c) 2026 Moritz Mantel
# SPDX-License-Identifier: GPL-2.0-only

CFLAGS ?= -O2 -g -Wall -Wextra
CHECK_CFLAGS ?= -O1 -g -Wall -Wextra -fsanitize=address,undefined \
	-fno-sanitize-recover=undefined

PREFIX ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin
MANDIR ?= $(PREFIX)/share/man

all: fcswitch

fcswitch: fcswitch.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

test/check: test/check.c fcswitch.c
	$(CC) $(CPPFLAGS) $(CHECK_CFLAGS) -o $@ $<

check: test/check
	test/check
	sh -n examples/san.sh
	sh -n test/kernel.sh

install: fcswitch
	install -d $(DESTDIR)$(SBINDIR) $(DESTDIR)$(MANDIR)/man8
	install -m 755 fcswitch $(DESTDIR)$(SBINDIR)/fcswitch
	install -m 644 fcswitch.8 $(DESTDIR)$(MANDIR)/man8/fcswitch.8

uninstall:
	rm -f $(DESTDIR)$(SBINDIR)/fcswitch $(DESTDIR)$(MANDIR)/man8/fcswitch.8

clean:
	rm -f fcswitch test/check

.PHONY: all check install uninstall clean
