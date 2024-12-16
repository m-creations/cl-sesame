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
