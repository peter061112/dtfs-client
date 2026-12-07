# The caller supplies the exact, target kernel kbuild tree.
ifneq ($(KERNELRELEASE),)
obj-m += dtfs.o
ccflags-y += -Werror
else
KDIR ?= /lib/modules/$(shell uname -r)/build
.PHONY: all clean
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif
