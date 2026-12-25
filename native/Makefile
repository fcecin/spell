CC      ?= cc
STRIP   ?= strip
PKG_CFG := $(shell pkg-config --cflags --libs x11 openssl zlib 2>/dev/null)
LIBS    := $(if $(PKG_CFG),$(PKG_CFG),-lX11 -lssl -lcrypto -lz) -lm

WARN    := -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror
CFLAGS  := $(WARN) -O2 -ffunction-sections -fdata-sections
LDFLAGS := -Wl,--gc-sections $(LIBS)

ASAN_FLAGS := $(WARN) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

SRCS := wasm_vm.c ws_client.c spell_native.c
HDRS := wasm_vm.h ws_client.h

.PHONY: all asan clean

all: spell-native

spell-native: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)
	$(STRIP) --strip-all $@

asan: spell-native-asan

spell-native-asan: $(SRCS) $(HDRS)
	$(CC) $(ASAN_FLAGS) -o $@ $(SRCS) $(LIBS)

clean:
	rm -f spell-native spell-native-asan *.o
