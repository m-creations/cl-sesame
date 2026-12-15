# SPDX-FileCopyrightText: © 2024 m-creations GmbH
# SPDX-License-Identifier: AGPL-3.0-or-later

# Lisp side only; the C shim builds with `make -C libsesame`.

.PHONY: test build clean

build:
	sbcl --non-interactive --eval '(ql:quickload "cl-sesame")'

test:
	sbcl --non-interactive \
	     --eval '(ql:quickload "cl-sesame/test")' \
	     --eval '(asdf:test-system "cl-sesame")'

clean:
	rm -rf $(HOME)/.cache/common-lisp/*$(CURDIR)
