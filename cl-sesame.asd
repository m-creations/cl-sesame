;;;; SPDX-License-Identifier: AGPL-3.0-or-later

(defsystem "cl-sesame"
  :description "OAuth 2.0 / OpenID Connect authorisation server, with
JOSE cryptography via a C shim over OpenSSL."
  :author "m-creations GmbH"
  :licence "AGPL-3.0-or-later"
  :version "0.1.0"
  :depends-on ("cffi" "jaysimd")
  :pathname "src"
  :serial t
  :components ((:file "package")
               ;; library before ffi: the foreign library loads before any defcfun
               (:file "library")
               (:file "ffi")
               (:file "base64url")
               (:file "crypto")
               (:file "json")
               (:file "jwt")
               (:file "jwk"))
  :in-order-to ((test-op (test-op "cl-sesame/test"))))

(defsystem "cl-sesame/test"
  :description "Test suite for cl-sesame."
  :depends-on ("cl-sesame" "hu.dwim.stefil")
  :pathname "test"
  :serial t
  :components ((:file "package")
               (:file "suite")
               (:file "test-crypto")
               (:file "test-json")
               (:file "test-jwt"))
  :perform (test-op (op c)
             (uiop:symbol-call '#:cl-sesame/test '#:run-tests)))
