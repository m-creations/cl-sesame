;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defstruct (grant (:conc-name grant-))
  (access-token nil :read-only t)
  (refresh-token nil :read-only t)
  (id-token nil :read-only t)
  (expires-in nil :read-only t)
  (scope nil :type list :read-only t))

(define-condition token-error (error)
  ((code :initarg :code :reader token-error-code)
   (description :initarg :description :initform nil
                :reader token-error-description))
  (:report (lambda (condition stream)
             (format stream "~a~@[: ~a~]"
                     (token-error-code condition)
                     (token-error-description condition)))))

(defun refuse (code &optional description)
  (error 'token-error :code code :description description))

(defun issue-code (store request &key subject claims id-token-claims)
  (let ((code (random-token)))
    (store-code store code
                (list :client-id (client-id (request-client request))
                      :redirect-uri (request-redirect-uri request)
                      :challenge (request-challenge request)
                      :scope (request-scope request)
                      :nonce (request-nonce request)
                      :subject subject
                      :claims claims
                      :id-token-claims id-token-claims
                      :auth-time (now)
                      ;; the family of the tokens from this code, so that a replay can name it
                      :family (random-token 16)
                      :issued-at (now)))
    code))

(defun exchange-code (issuer store &key code client-id client-secret
                                        client-assertion client-assertion-type
                                        redirect-uri code-verifier clients)
  (let ((client (and client-id (find-client client-id clients))))
    (unless client
      (refuse "invalid_client" "no such client"))
    (unless (client-grant-type-p client "authorization_code")
      (refuse "unauthorized_client"
              "this client is not registered for authorization_code"))
    (unless (authenticate-client client
                                 :secret client-secret
                                 :assertion client-assertion
                                 :assertion-type client-assertion-type
                                 :audiences (issuer-audiences issuer)
                                 :max-assertion-lifetime
                                 (issuer-max-assertion-lifetime issuer)
                                 :store store)
      (refuse "invalid_client" "client authentication failed"))
    ;; redeem first: a code that fails a check below is used up too
    (multiple-value-bind (record spent)
        (if code (redeem-code store code) (values nil nil))
      ;; a code presented twice: revoke the whole family
      (when spent
        (revoke-family store (getf spent :family))
        (refuse "invalid_grant" "authorization code has already been used"))
      (unless record
        (refuse "invalid_grant" "unknown or already redeemed code"))
      (unless (equal (getf record :client-id) (client-id client))
        (refuse "invalid_grant" "code was issued to another client"))
      (unless (and redirect-uri
                   (equal (getf record :redirect-uri) redirect-uri))
        (refuse "invalid_grant" "redirect_uri does not match the request"))
      ;; the challenge recorded with the code decides, not the request
      (let ((challenge (getf record :challenge)))
        (cond (challenge
               (unless (pkce-matches-p code-verifier challenge)
                 (refuse "invalid_grant"
                         "code_verifier does not match the challenge")))
              (code-verifier
               ;; no challenge was registered: a verifier is refused
               (refuse "invalid_grant"
                       "a code_verifier was sent for a code issued ~
                        without a challenge"))))
      (when (> (now) (+ (getf record :issued-at) (issuer-code-lifetime issuer)))
        (refuse "invalid_grant" "code has expired"))
      (issue-grant issuer store client
                   :subject (getf record :subject)
                   :scope (getf record :scope)
                   :claims (getf record :claims)
                   :id-token-claims (getf record :id-token-claims)
                   :nonce (getf record :nonce)
                   :auth-time (getf record :auth-time)
                   :family (getf record :family)))))

(defun issue-grant (issuer store client &key subject scope claims family
                                             id-token-claims nonce auth-time
                                             (refresh-p t) (id-token-p t))
  (let* ((expires-in (issuer-access-token-lifetime issuer))
         (issued-at (now))
         (access-token
           (encode-jwt (append (list (cons "iss" (issuer-name issuer))
                                     (cons "sub" subject)
                                     ;; the resource server, not the client
                                     (cons "aud" (issuer-access-audience issuer))
                                     (cons "scope" (join-scope scope))
                                     (cons "iat" issued-at)
                                     (cons "exp" (+ issued-at expires-in)))
                               claims)
                       (issuer-signing-key issuer)
                       :kid (issuer-kid issuer)))
         (refresh-token (and refresh-p (random-token))))
    (when refresh-p
      (store-refresh store refresh-token
                     (list :client-id (client-id client)
                           :subject subject
                           :scope scope
                           :claims claims
                           :id-token-claims id-token-claims
                           :nonce nonce
                           :auth-time auth-time
                           :family family
                           :issued-at issued-at
                           ;; recorded: the store has no issuer to ask when sweeping
                           :expires-at (+ issued-at
                                          (issuer-refresh-token-lifetime
                                           issuer)))))
    (make-grant :access-token access-token
                :refresh-token refresh-token
                ;; only when the client asked for the user's identity
                :id-token (when (and id-token-p (openid-requested-p scope))
                            (issue-id-token issuer client
                                            :subject subject
                                            :nonce nonce
                                            :auth-time auth-time
                                            :access-token access-token
                                            :claims id-token-claims))
                :expires-in expires-in
                :scope scope)))

(defun refresh-tokens (issuer store &key refresh-token client-id
                                         client-secret client-assertion
                                         client-assertion-type scope clients)
  (let ((client (and client-id (find-client client-id clients))))
    (unless client
      (refuse "invalid_client" "no such client"))
    (unless (client-grant-type-p client "refresh_token")
      (refuse "unauthorized_client"
              "this client is not registered for refresh_token"))
    (unless (authenticate-client client
                                 :secret client-secret
                                 :assertion client-assertion
                                 :assertion-type client-assertion-type
                                 :audiences (issuer-audiences issuer)
                                 :max-assertion-lifetime
                                 (issuer-max-assertion-lifetime issuer)
                                 :store store)
      (refuse "invalid_client" "client authentication failed"))
    (multiple-value-bind (record spent)
        (if refresh-token
            (redeem-refresh store refresh-token)
            (values nil nil))
      (when spent
        (revoke-family store (getf spent :family))
        (refuse "invalid_grant" "refresh token has already been used"))
      (unless record
        (refuse "invalid_grant" "unknown refresh token"))
      (unless (equal (getf record :client-id) (client-id client))
        ;; another client's refresh token
        (revoke-family store (getf record :family))
        (refuse "invalid_grant" "refresh token belongs to another client"))
      (when (> (now) (+ (getf record :issued-at)
                        (issuer-refresh-token-lifetime issuer)))
        (revoke-family store (getf record :family))
        (refuse "invalid_grant" "refresh token has expired"))
      ;; A refresh may narrow its scope but never widen it.
      (let ((narrowed (if scope
                          (intersection (split-scope scope)
                                        (getf record :scope)
                                        :test #'string=)
                          (getf record :scope))))
        (issue-grant issuer store client
                     :subject (getf record :subject)
                     :scope narrowed
                     :claims (getf record :claims)
                     :id-token-claims (getf record :id-token-claims)
                     ;; no nonce in a refreshed identity token
                     :auth-time (getf record :auth-time)
                     :family (getf record :family))))))

(defun client-credentials-grant (issuer store &key client-id client-secret
                                                   client-assertion
                                                   client-assertion-type
                                                   scope clients claims)
  (let ((client (and client-id (find-client client-id clients))))
    (unless client
      (refuse "invalid_client" "no such client"))
    (unless (client-grant-type-p client "client_credentials")
      (refuse "unauthorized_client"
              "this client is not registered for client_credentials"))
    ;; a public client has no credential
    (unless (client-confidential-p client)
      (refuse "invalid_client" "a public client cannot use this grant"))
    (unless (authenticate-client client
                                 :secret client-secret
                                 :assertion client-assertion
                                 :assertion-type client-assertion-type
                                 :audiences (issuer-audiences issuer)
                                 :max-assertion-lifetime
                                 (issuer-max-assertion-lifetime issuer)
                                 :store store)
      (refuse "invalid_client" "client authentication failed"))
    (let ((granted (granted-scope client scope)))
      (unless granted
        ;; no requested scope is granted: refuse here
        (refuse "invalid_scope" "no requested scope is registered ~
                                 for this client"))
      (issue-grant issuer store client
                   ;; The client is the subject: there is nobody else.
                   :subject (client-id client)
                   :scope granted
                   :claims claims
                   :refresh-p nil
                   :id-token-p nil))))

(defun grant-response (grant)
  (append (list (cons "access_token" (grant-access-token grant))
                (cons "token_type" "Bearer")
                (cons "expires_in" (grant-expires-in grant)))
          (when (grant-refresh-token grant)
            (list (cons "refresh_token" (grant-refresh-token grant))))
          (when (grant-id-token grant)
            (list (cons "id_token" (grant-id-token grant))))
          (when (grant-scope grant)
            (list (cons "scope" (join-scope (grant-scope grant)))))))
