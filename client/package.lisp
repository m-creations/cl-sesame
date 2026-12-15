;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(defpackage #:cl-sesame/client
  (:use #:common-lisp)
  (:nicknames #:sesame.client)
  (:import-from #:cl-sesame
                #:now
                #:sha256
                #:random-token
                #:base64url-encode
                #:base64url-decode
                #:secure-equal-p
                #:verify-jwt
                #:decode-jwt
                #:parse-json
                #:json-string)
  (:export
   ;; the relying party
   #:relying-party
   #:make-relying-party
   #:party-client-id
   #:party-client-secret
   #:party-redirect-uri
   #:party-scope
   #:party-issuer
   #:party-authorization-endpoint
   #:party-token-endpoint
   #:party-jwks-uri
   #:party-issuer-key
   #:discover
   #:fetch-issuer-key
   ;; one authorisation attempt
   #:attempt
   #:attempt-state
   #:attempt-nonce
   #:attempt-verifier
   #:begin-authorization
   #:read-redirect
   ;; tokens
   #:exchange-code
   #:refresh
   #:tokens
   #:tokens-access-token
   #:tokens-refresh-token
   #:tokens-id-token
   #:tokens-claims
   #:tokens-expires-in
   #:tokens-scope
   ;; failures
   #:client-error
   #:client-error-reason
   #:client-error-detail))
