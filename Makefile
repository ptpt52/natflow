# build modules
#EXTRA_CFLAGS = -Wall
obj-m += natflow.o

natflow-y += natflow_main.o natflow_common.o natflow_l7.o natflow_path.o natflow_fastnat.o natflow_user.o natflow_qos.o natflow_zone.o natflow_urllogger.o natflow_conntrack.o natflow_history.o

ccflags-y += $(EXTRA_CFLAGS) -Wall -Werror -Wno-stringop-overread

ifdef NO_DEBUG
ccflags-y += -Wno-unused -Os -DNO_DEBUG
endif

# Optimize fastnat hits for speed without growing conntrack and vline code.
CFLAGS_natflow_fastnat.o += -O2

# The API belongs to the target kernel, not to a board name or a host header.
ifdef srctree
# Match complete -DNAME[=value] or -D NAME[=value] options without changing ccflags-y.
natflow_probe_flags := $(subst -D ,-D,$(strip $(EXTRA_CFLAGS)))
natflow_has_define = $(filter -D$(1) -D$(1)=%,$(natflow_probe_flags))

ifneq ($(call natflow_has_define,CONFIG_NATFLOW_DPI),)
natflow-y += natflow_dpi.o natflow_dpi_provider.o natflow_unknown.o
obj-m += natflow_dpi_lib.o
endif

# Some OpenWrt 4.14 trees backport the per-family netns_nf hook arrays.
ifeq ($(call natflow_has_define,NATFLOW_NF_HOOKS_HAVE_FAMILY_ARRAYS),)
ifneq ($(shell grep -qs 'hooks_ipv4[[:space:]]*\[' "$(srctree)/include/net/netns/netfilter.h" && echo y),)
CFLAGS_natflow_qos.o += -DNATFLOW_NF_HOOKS_HAVE_FAMILY_ARRAYS=1
endif
endif
# Some vendor or stable kernels backport or drop ip_set_type_variant.region_lock.
ifeq ($(call natflow_has_define,NATFLOW_HAVE_IP_SET_REGION_LOCK),)
ifneq ($(shell test -r "$(srctree)/include/linux/netfilter/ipset/ip_set.h" && echo y),)
ifneq ($(shell grep -qs 'bool[[:space:]][[:space:]]*region_lock[[:space:]]*;' "$(srctree)/include/linux/netfilter/ipset/ip_set.h" && echo y),)
CFLAGS_natflow_common.o += -DNATFLOW_HAVE_IP_SET_REGION_LOCK=1
else
CFLAGS_natflow_common.o += -DNATFLOW_HAVE_IP_SET_REGION_LOCK=0
endif
endif
endif
endif
ifneq ($(wildcard $(srctree)/include/linux/qca_ppe_natflow.h),)
ccflags-y += -DNATFLOW_QCA_PPE_API_AVAILABLE
endif
ifneq ($(wildcard $(srctree)/include/linux/zte_nppt_natflow.h),)
ccflags-y += -DNATFLOW_ZTE_NPPT_API_AVAILABLE
endif

# Keep individual L7 data-plane frames bounded.  The cumulative call-chain
# budget is reviewed separately with compiler-generated .su files.
CFLAGS_natflow_l7.o += -Werror=frame-larger-than=512
CFLAGS_natflow_dpi.o += -Werror=frame-larger-than=512
CFLAGS_natflow_unknown.o += -Werror=frame-larger-than=512
CFLAGS_natflow_dpi_lib.o += -Werror=frame-larger-than=512
CFLAGS_natflow_urllogger.o += -Werror=frame-larger-than=512

ifndef KERNELRELEASE
KERNELRELEASE := $(shell uname -r)
endif

KERNELDIR ?= /lib/modules/$(KERNELRELEASE)/build
KMAKE := $(MAKE) -C $(KERNELDIR) M=$(CURDIR)

all: modules

modules:
	+$(KMAKE) modules

# Isolate modpost output to preserve the installed core's symbol versions.
NATFLOW_CORE_SYMVERS ?= $(CURDIR)/Module.symvers
.PHONY: dpi-lib
dpi-lib:
	@grep -qw natflow_dpi_register "$(NATFLOW_CORE_SYMVERS)" || \
		{ echo "Supply NATFLOW_CORE_SYMVERS from a DPI-enabled core build"; exit 1; }
	mkdir -p .dpi-lib
	cp Makefile natflow_dpi_lib.c natflow_dpi_lib.h natflow_dpi.h natflow_l7.h .dpi-lib/
	+$(MAKE) -C "$(KERNELDIR)" M="$(CURDIR)/.dpi-lib" \
		KBUILD_EXTRA_SYMBOLS="$(abspath $(NATFLOW_CORE_SYMVERS))" \
		EXTRA_CFLAGS="$(EXTRA_CFLAGS) -DCONFIG_NATFLOW_DPI" natflow_dpi_lib.ko

modules_install:
	+$(KMAKE) modules_install

install: modules_install
	depmod

modules_clean:
	+$(KMAKE) clean

clean: modules_clean
	$(RM) -r .dpi-lib
