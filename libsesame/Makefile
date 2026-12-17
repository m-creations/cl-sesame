# SPDX-FileCopyrightText: © 2024 m-creations GmbH
# SPDX-License-Identifier: AGPL-3.0-or-later

# replace only make's own default of CC
ifeq ($(origin CC),default)
CC := gcc
endif

CFLAGS += -Wall -Wextra -O2 -Isrc
CPPFLAGS += $(shell pkg-config --cflags libcrypto)
LDLIBS += $(shell pkg-config --libs libcrypto)

BUILD := build

.PHONY: all lib clean

all: lib

SONAME := libsesame.so.0

lib: $(BUILD)/libsesame.so

# CPPFLAGS and LDFLAGS are honoured: a distribution build passes its hardening flags there
$(BUILD)/$(SONAME): src/sesame.c src/sesame.h
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared $(LDFLAGS) -Wl,-soname,$(SONAME) \
	  -o $@ src/sesame.c $(LDLIBS)

$(BUILD)/libsesame.so: $(BUILD)/$(SONAME)
	ln -sf $(SONAME) $@

clean:
	rm -rf $(BUILD)
