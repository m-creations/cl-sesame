;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(defpackage #:cl-sesame/provider
  (:use #:common-lisp)
  (:nicknames #:sesame.provider)
  (:import-from #:cl-sesame
                #:now
                #:sha256
                #:random-token
                #:base64url-encode
                #:secure-equal-p
                #:encode-jwt)
  (:export
   ;; clients
   #:client
   #:make-client
   #:client-id
   #:client-redirect-uris
   #:client-scopes
   #:client-confidential-p
   #:client-secret-hash
   #:client-keys
   #:client-grant-types
   #:client-require-pkce
   #:client-grant-type-p
   #:find-client
   #:+interactive-grant-types+
   #:+jwt-bearer-assertion-type+
   ;; stores
   #:store
   #:memory-store
   #:make-memory-store
   #:store-code
   #:redeem-code
   #:store-refresh
   #:redeem-refresh
   #:revoke-family
   #:consume-jti
   ;; the authorisation request
   #:authorization-request
   #:make-authorization-request
   #:request-client
   #:request-redirect-uri
   #:request-scope
   #:request-state
   #:request-challenge
   #:request-nonce
   #:validate-authorization-request
   #:redirect-uri-for-error
   ;; issuing and exchanging
   #:issue-code
   #:exchange-code
   #:refresh-tokens
   #:client-credentials-grant
   #:grant
   #:grant-access-token
   #:grant-refresh-token
   #:grant-id-token
   #:grant-expires-in
   #:grant-scope
   #:grant-response
   ;; configuration
   #:issuer
   #:make-issuer
   #:issuer-name
   #:issuer-signing-key
   #:issuer-kid
   #:issuer-audience
   #:issuer-token-endpoint
   #:issuer-access-audience
   #:issuer-audiences
   #:issuer-public-key
   #:issuer-retired-keys
   #:issuer-active-key
   #:issuer-key-set
   #:issuer-jwks
   #:issuer-verification-key
   #:issuer-access-token-lifetime
   #:issuer-code-lifetime
   #:issuer-refresh-token-lifetime
   #:issuer-id-token-lifetime
   ;; openid connect
   #:issue-id-token
   #:access-token-hash
   #:discovery-document
   #:userinfo-response
   #:openid-requested-p
   ;; errors
   #:token-error
   #:token-error-code
   #:token-error-description
   ;; scope helpers
   #:split-scope
   #:join-scope))
