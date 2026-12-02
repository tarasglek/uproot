ARCH ?= $(shell uname -m)

.PHONY: all clean prebuilt install uninstall

all:
	$(MAKE) -C src ARCH=$(ARCH)

prebuilt:
	$(MAKE) -C src prebuilt

install: all
	./install.sh

uninstall:
	./install.sh --uninstall

clean:
	$(MAKE) -C src clean
	rm -rf uproot prebuilt
