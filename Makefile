CFLAGS ?= -O2 -g -Wall -Wextra

PREFIX ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin
MANDIR ?= $(PREFIX)/share/man

all: fcswitch

fcswitch: fcswitch.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

install: fcswitch
	install -d $(DESTDIR)$(SBINDIR) $(DESTDIR)$(MANDIR)/man8
	install -m 755 fcswitch $(DESTDIR)$(SBINDIR)/fcswitch
	install -m 644 fcswitch.8 $(DESTDIR)$(MANDIR)/man8/fcswitch.8

uninstall:
	rm -f $(DESTDIR)$(SBINDIR)/fcswitch $(DESTDIR)$(MANDIR)/man8/fcswitch.8

clean:
	rm -f fcswitch

.PHONY: all install uninstall clean
