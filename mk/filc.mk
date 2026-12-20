# The standalone Fil-C toolchain (filc-<version>): the C and C++ compilers of the build
# machine, with the static and the shared Fil-C runtime and the Fil-C musl libc (pizfix) of
# the target. Thus an x86_64 machine compiles for aarch64 without emulation, and the other
# way round. The linker and the kernel headers are the binutils and the Linux headers of the
# target, which the machine has (the Dockerfile installs the Debian cross packages).
#
#   make -f mk/filc.mk filc
#   make -f mk/filc.mk filc FILC_TARGET_ARCH=arm64 \
#     FILC_KERNEL_INCLUDE=/usr/aarch64-linux-gnu/include
#
# The archive of each architecture is kept in FILC_CACHE, so a second install downloads
# nothing. tools/update-library.py writes the version and the SHA-256 lines below.
FILC_VERSION := 0.687
FILC_SHA256_AMD64 := aab538401f78a47ab261ee79afed8c6b99e1d4848e263ae159a75b03c1288da1
FILC_SHA256_ARM64 := f1337799051664f93c7712141deaebe78571ae96ffcf05563d517b89440bcbc0
FILC_RELEASES := https://github.com/pizlonator/fil-c/releases/download

# The directory of the toolchain, and the directory of the commands filcc and fil++.
FILC_PREFIX ?= /opt/filc
FILC_BIN ?= /usr/local/bin
FILC_CACHE ?= /var/cache/filc
# The architectures as Docker names them: amd64 or arm64.
FILC_BUILD_ARCH ?= $(subst x86_64,amd64,$(subst aarch64,arm64,$(shell uname -m)))
FILC_TARGET_ARCH ?= $(FILC_BUILD_ARCH)
# The include directory with the linux/, asm-generic/ and asm/ headers of the target.
FILC_KERNEL_INCLUDE ?= /usr/include

filc_arch = $(if $(filter amd64,$1),x86_64,$(if $(filter arm64,$1),aarch64,\
  $(error Fil-C does not support $1)))
filc_sha256 = $(FILC_SHA256_$(if $(filter amd64,$1),AMD64,ARM64))
filc_name = filc-$(FILC_VERSION)-linux-$(call filc_arch,$1)
FILC_TRIPLE := $(call filc_arch,$(FILC_TARGET_ARCH))-linux-gnu
FILC_CONFIG_SITE := build/include/$(call filc_arch,$(FILC_TARGET_ARCH))-unknown-linux-gnu

# $(call filc_extract,ARCH,PATH): extracts PATH of the archive of ARCH to FILC_PREFIX, after
# the check of its SHA-256.
define filc_extract
	set -eu; archive="$(FILC_CACHE)/$(call filc_name,$1).tar.xz"; \
	if ! echo "$(call filc_sha256,$1)  $$archive" | sha256sum --check --status 2>/dev/null; then \
	  curl --fail --silent --show-error --location --output "$$archive.part" \
	    "$(FILC_RELEASES)/v$(FILC_VERSION)/$(call filc_name,$1).tar.xz"; \
	  echo "$(call filc_sha256,$1)  $$archive.part" | sha256sum --check; \
	  mv "$$archive.part" "$$archive"; \
	fi; \
	tar --extract --xz --strip-components=1 --directory "$(FILC_PREFIX)" --file "$$archive" \
	  "$(call filc_name,$1)/$2"
endef

filc:
	mkdir -p "$(FILC_PREFIX)" "$(FILC_CACHE)" "$(FILC_BIN)"
	$(call filc_extract,$(FILC_BUILD_ARCH),build)
	$(call filc_extract,$(FILC_TARGET_ARCH),pizfix)
# The C++ library has one header for each target (__config_site), in the compiler directory
# of the archive of that target.
ifneq ($(FILC_BUILD_ARCH),$(FILC_TARGET_ARCH))
	$(call filc_extract,$(FILC_TARGET_ARCH),$(FILC_CONFIG_SITE))
endif
# The kernel headers of the target, where the pizfix looks for them.
	mkdir -p "$(FILC_PREFIX)/pizfix/os-include"
	ln -sfn "$(FILC_KERNEL_INCLUDE)/linux" "$(FILC_PREFIX)/pizfix/os-include/linux"
	ln -sfn "$(FILC_KERNEL_INCLUDE)/asm-generic" "$(FILC_PREFIX)/pizfix/os-include/asm-generic"
	if [ -d "$(FILC_KERNEL_INCLUDE)/$(FILC_TRIPLE)/asm" ]; then \
	  ln -sfn "$(FILC_KERNEL_INCLUDE)/$(FILC_TRIPLE)/asm" "$(FILC_PREFIX)/pizfix/os-include/asm"; \
	else \
	  ln -sfn "$(FILC_KERNEL_INCLUDE)/asm" "$(FILC_PREFIX)/pizfix/os-include/asm"; \
	fi
# filcc and fil++ compile for the target. ar, nm, objcopy, objdump, ranlib, strip and ld are
# the binutils of the target, so that the build systems of the libraries find them.
	printf '#!/bin/sh\nexec %s/build/bin/filcc --target=%s "$$@"\n' "$(FILC_PREFIX)" "$(FILC_TRIPLE)" \
	  >"$(FILC_BIN)/filcc"
	printf '#!/bin/sh\nexec %s/build/bin/fil++ --target=%s "$$@"\n' "$(FILC_PREFIX)" "$(FILC_TRIPLE)" \
	  >"$(FILC_BIN)/fil++"
	chmod +x "$(FILC_BIN)/filcc" "$(FILC_BIN)/fil++"
	for tool in ar nm objcopy objdump ranlib strip ld; do \
	  ln -sfn "/usr/bin/$(FILC_TRIPLE)-$$tool" "$(FILC_BIN)/$$tool"; \
	done
	echo "$(FILC_TRIPLE)" >"$(FILC_PREFIX)/triple"
	echo "$(FILC_VERSION)" >"$(FILC_PREFIX)/version"

.PHONY: filc
