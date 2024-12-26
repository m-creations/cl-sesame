# replace only make's own default of CC
ifeq ($(origin CC),default)
CC := gcc
endif

CFLAGS += -Wall -Wextra -O2 -Isrc $(shell pkg-config --cflags libcrypto)
LDLIBS += $(shell pkg-config --libs libcrypto)

BUILD := build

.PHONY: all lib clean

all: lib

lib: $(BUILD)/libsesame.so

$(BUILD)/libsesame.so: src/sesame.c src/sesame.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -fPIC -shared -o $@ src/sesame.c $(LDLIBS)

clean:
	rm -rf $(BUILD)
