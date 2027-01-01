MODNAME := rooti.o
SOURCES_C := $(shell find $(src) -type l -name '*.c' -printf '%P\n')
SOURCES_S := $(shell find $(src) -type l -name '*.S' -printf '%P\n')
OBJECTS += $(SOURCES_C:.c=.o) $(SOURCES_S:.S=.o)

obj-m := $(MODNAME)
rooti-objs := $(OBJECTS)
ccflags-y := -g0 -O2
ccflags-y += -DROOTI_CONFIG_HIDE_CHILD_PROCS -DROOTI_CONFIG_USE_FENTRY_OFFSET
ccflags-y += -DROOTI_DEBUG_SHOWME -DROOTI_DEBUG_LOGGING
