;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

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

(defsystem "cl-sesame/provider"
  :description "OAuth 2.0 authorisation server logic, as functions over
plain data: no transport, no storage, no user interface."
  :author "m-creations GmbH"
  :licence "AGPL-3.0-or-later"
  :depends-on ("cl-sesame")
  :pathname "provider"
  :serial t
  :components ((:file "package")
               (:file "clients")
               (:file "store")
               ;; the issuer before both users of it
               (:file "issuer")
               (:file "authorize")
               ;; oidc before tokens: ISSUE-GRANT mints identity tokens through it
               (:file "oidc")
               (:file "tokens")))

(defsystem "cl-sesame/client"
  :description "An OAuth 2.0 / OpenID Connect client, chiefly so the test
suite can drive the provider adversarially over real HTTP."
  :author "m-creations GmbH"
  :licence "AGPL-3.0-or-later"
  :depends-on ("cl-sesame" "hclo")
  :pathname "client"
  :serial t
  :components ((:file "package")
               (:file "client")))

(defsystem "cl-sesame/test"
  :description "Test suite for cl-sesame."
  :depends-on ("cl-sesame" "cl-sesame/provider" "cl-sesame/client"
               "hu.dwim.stefil")
  :pathname "test"
  :serial t
  :components ((:file "package")
               (:file "suite")
               (:file "test-crypto")
               (:file "test-json")
               (:file "test-jwt")
               (:file "test-provider")
               (:file "test-backend")
               (:file "test-client"))
  :perform (test-op (op c)
             (uiop:symbol-call '#:cl-sesame/test '#:run-tests)))
