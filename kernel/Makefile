# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# YukiZygisk - External-module build wrapper for the kernel directory.
#
# License: Author's work under Apache-2.0; when used as a kernel module
# (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
#
# Author: Rouyashiki Developers

ifneq ($(KERNELRELEASE),)
include $(src)/Kbuild
else

KDIR ?= /lib/modules/$(shell uname -r)/build
KBUILD_ARGS := M=$(CURDIR)
KERNEL_RELEASE := $(shell cat $(KDIR)/include/config/kernel.release 2>/dev/null)
KERNEL_HAS_MO := $(shell echo "$(KERNEL_RELEASE)" | \
	awk -F. '{print ($$1 > 6 || ($$1 == 6 && $$2 >= 13))}')
# Linux 6.13 added MO= for a separate module output directory.
ifeq ($(KERNEL_HAS_MO),1)
KBUILD_ARGS += MO=$(CURDIR)
endif

.PHONY: all modules clean

all: modules

modules:
	$(MAKE) -C $(KDIR) $(KBUILD_ARGS) modules

clean:
	$(MAKE) -C $(KDIR) $(KBUILD_ARGS) clean

endif
