;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(defpackage #:cl-sesame
  (:use #:common-lisp)
  (:nicknames #:sesame)
  (:export
   ;; conditions
   #:sesame-error
   #:sesame-error-status
   #:sesame-error-operation
   ;; keys
   #:generate-rsa-key
   #:public-key
   #:rsa-public-parameters
   #:rsa-public-key
   #:jwk-public-key
   ;; signing
   #:sign-rs256
   #:verify-rs256
   ;; encoding
   #:base64url-encode
   #:base64url-decode
   ;; randomness and digests
   #:random-octets
   #:random-token
   #:sha256
   ;; passwords
   #:derive-key
   #:secure-equal-p
   #:hash-password
   #:verify-password
   ;; json
   #:json-write-error
   #:write-json
   #:json-string
   #:json-octets
   #:parse-json
   ;; tokens
   #:*clock*
   #:now
   #:encode-jwt
   #:decode-jwt
   #:jwt-kid
   #:verify-jwt
   ;; key sets
   #:public-jwk
   #:jwks))
