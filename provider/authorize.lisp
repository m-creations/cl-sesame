;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defstruct (authorization-request (:conc-name request-))
  (client nil :read-only t)
  (redirect-uri nil :type string :read-only t)
  (scope nil :type list :read-only t)
  (state nil :read-only t)
  ;; NIL when the client is registered without PKCE; carried on the code
  (challenge nil :read-only t)
  ;; carried through to the identity token unchanged
  (nonce nil :read-only t))

(defparameter +challenge-method+ "S256")

(defun pkce-matches-p (verifier challenge)
  (and verifier
       challenge
       (secure-equal-p (base64url-encode (sha256 verifier))
                       challenge)))

(defun validate-authorization-request
    (&key client-id redirect-uri response-type scope state nonce
          code-challenge code-challenge-method clients)
  (let ((client (and client-id (find-client client-id clients))))
    (cond
      ;; Nothing below here may redirect: the destination is unproven.
      ((null client) (values :reject :unknown-client))
      ((null (matching-redirect-uri client redirect-uri))
       (values :reject :redirect-uri-mismatch))
      ;; the redirect URI is registered: from here errors go to the client
      ((not (equal response-type "code"))
       (values :redirect "unsupported_response_type" state))
      ;; no code for a client that cannot redeem one
      ((not (client-grant-type-p client "authorization_code"))
       (values :redirect "unauthorized_client" state))
      ;; PKCE is required unless the registration says otherwise
      ((and (null code-challenge) (client-require-pkce client))
       (values :redirect "invalid_request" state))
      ;; a challenge that is present must use a method this server implements
      ((and code-challenge
            (not (equal code-challenge-method +challenge-method+)))
       (values :redirect "invalid_request" state))
      (t
       (values :ok
               (make-authorization-request
                :client client
                :redirect-uri redirect-uri
                :scope (granted-scope client scope)
                :state state
                :challenge code-challenge
                :nonce nonce))))))

(defun redirect-uri-for-error (uri error state &key description)
  (format nil "~a~aerror=~a~@[&state=~a~]~@[&error_description=~a~]"
          uri
          (if (find #\? uri) "&" "?")
          error
          (and state (url-encode state))
          (and description (url-encode description))))

(defun url-encode (string)
  (with-output-to-string (stream)
    (loop for octet across (cl-sesame::octets string)
          for char = (code-char octet)
          do (if (or (alpha-char-p char) (digit-char-p char)
                     (find char "-._~"))
                 (write-char char stream)
                 (format stream "%~2,'0x" octet)))))
