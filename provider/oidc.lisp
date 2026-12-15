;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defparameter +openid-scope+ "openid")

(defun openid-requested-p (scope)
  (member +openid-scope+ scope :test #'string=))

(defun access-token-hash (access-token)
  (let ((digest (sha256 access-token)))
    (base64url-encode (subseq digest 0 (floor (length digest) 2)))))

(defun issue-id-token (issuer client &key subject nonce access-token
                                          auth-time claims)
  (let ((issued-at (now)))
    (encode-jwt
     (append (list (cons "iss" (issuer-name issuer))
                   (cons "sub" subject)
                   ;; the audience of an identity token is the client
                   (cons "aud" (client-id client))
                   (cons "iat" issued-at)
                   (cons "exp" (+ issued-at (issuer-id-token-lifetime issuer))))
             ;; the nonce is echoed only when the client sent one
             (when nonce (list (cons "nonce" nonce)))
             (when auth-time (list (cons "auth_time" auth-time)))
             (when access-token
               (list (cons "at_hash" (access-token-hash access-token))))
             claims)
     (issuer-signing-key issuer)
     :kid (issuer-kid issuer))))

(defun userinfo-response (subject &key claims)
  (unless subject
    (error 'token-error :code "invalid_token"
                        :description "no subject to report"))
  (cons (cons "sub" subject) claims))

(defun discovery-document (issuer &key authorization-endpoint token-endpoint
                                       jwks-uri userinfo-endpoint
                                       (scopes '("openid"))
                                       (grant-types '("authorization_code"
                                                      "refresh_token"))
                                       (auth-methods '("client_secret_basic"
                                                       "client_secret_post"
                                                       "none"))
                                       (claims '("sub" "iss" "aud" "exp" "iat")))
  (append
   (list (cons "issuer" (issuer-name issuer))
         (cons "authorization_endpoint" authorization-endpoint)
         (cons "token_endpoint" token-endpoint)
         (cons "jwks_uri" jwks-uri)
         (cons "response_types_supported" #("code"))
         (cons "grant_types_supported" (coerce grant-types 'vector))
         (cons "subject_types_supported" #("public"))
         (cons "id_token_signing_alg_values_supported" #("RS256"))
         ;; S256 alone
         (cons "code_challenge_methods_supported" #("S256"))
         (cons "token_endpoint_auth_methods_supported"
               (coerce auth-methods 'vector))
         ;; required when private_key_jwt is among the methods
         (cons "token_endpoint_auth_signing_alg_values_supported"
               #("RS256"))
         (cons "scopes_supported" (coerce scopes 'vector))
         (cons "claims_supported" (coerce claims 'vector)))
   ;; omitted, not null, when there is none
   (when userinfo-endpoint
     (list (cons "userinfo_endpoint" userinfo-endpoint)))))
