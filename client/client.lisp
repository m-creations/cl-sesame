;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/client)

(define-condition client-error (error)
  ((reason :initarg :reason :reader client-error-reason)
   (detail :initarg :detail :initform nil :reader client-error-detail))
  (:report (lambda (condition stream)
             (format stream "~a~@[: ~a~]"
                     (client-error-reason condition)
                     (client-error-detail condition)))))

(defun fail (reason &optional detail)
  (error 'client-error :reason reason :detail detail))

(defstruct (relying-party (:conc-name party-))
  (client-id nil :type string :read-only t)
  (client-secret nil :read-only t)
  (redirect-uri nil :type string :read-only t)
  (scope '("openid") :type list :read-only t)
  ;; Filled from the discovery document, or supplied directly.
  (issuer nil)
  (authorization-endpoint nil)
  (token-endpoint nil)
  (jwks-uri nil)
  ;; The key identity tokens are verified against, as PEM.
  (issuer-key nil))

(defparameter *http-timeout* 15000)

(defun get-json (url)
  (multiple-value-bind (status body)
      (handler-case (hclo:http-request url :timeout *http-timeout*)
        (hclo:http-error (condition) (fail :unreachable (princ-to-string condition))))
    (unless (= status 200)
      (fail :unexpected-status (format nil "~a returned ~a" url status)))
    (or (parse-json body)
        (fail :malformed-json url))))

(defun discover (party &key issuer)
  (let* ((issuer (or issuer (party-issuer party)))
         (url (format nil "~a/.well-known/openid-configuration" issuer))
         (document (get-json url))
         (advertised (gethash "issuer" document)))
    (unless (equal advertised issuer)
      (fail :issuer-mismatch
            (format nil "asked ~a, document says ~a" issuer advertised)))
    (setf (party-issuer party) advertised
          (party-authorization-endpoint party)
          (gethash "authorization_endpoint" document)
          (party-token-endpoint party) (gethash "token_endpoint" document)
          (party-jwks-uri party) (gethash "jwks_uri" document))
    party))

(defun fetch-issuer-key (party &key kid)
  (let* ((document (get-json (or (party-jwks-uri party)
                                 (fail :no-jwks-uri))))
         (keys (coerce (or (gethash "keys" document) #()) 'list))
         (usable (remove-if-not
                  (lambda (key)
                    (and (equal "RSA" (gethash "kty" key))
                         (or (null kid) (equal kid (gethash "kid" key)))))
                  keys)))
    (cond ((null usable) (fail :no-usable-key kid))
          ((and (null kid) (rest usable))
           (fail :ambiguous-key "several keys and no kid to choose by"))
          (t (setf (party-issuer-key party)
                   (cl-sesame:jwk-public-key (gethash "n" (first usable))
                                             (gethash "e" (first usable))))
             party))))

(defstruct (attempt (:conc-name attempt-))
  (state nil :type string :read-only t)
  (nonce nil :type string :read-only t)
  (verifier nil :type string :read-only t))

(defun url-encode (string)
  (with-output-to-string (out)
    (loop for octet across (cl-sesame::octets string)
          for char = (code-char octet)
          do (if (or (alpha-char-p char) (digit-char-p char)
                     (find char "-._~"))
                 (write-char char out)
                 (format out "%~2,'0x" octet)))))

(defun begin-authorization (party)
  (let* ((attempt (make-attempt :state (random-token 24)
                                :nonce (random-token 24)
                                :verifier (random-token 32)))
         (challenge (base64url-encode (sha256 (attempt-verifier attempt)))))
    (values
     (format nil "~a?response_type=code&client_id=~a&redirect_uri=~a~
                  &scope=~a&state=~a&nonce=~a~
                  &code_challenge=~a&code_challenge_method=S256"
             (or (party-authorization-endpoint party)
                 (fail :no-authorization-endpoint))
             (url-encode (party-client-id party))
             (url-encode (party-redirect-uri party))
             (url-encode (format nil "~{~a~^ ~}" (party-scope party)))
             (url-encode (attempt-state attempt))
             (url-encode (attempt-nonce attempt))
             challenge)
     attempt)))

(defun query-parameter (uri name)
  (let ((start (search (format nil "~a=" name) uri)))
    (when start
      (let ((from (+ start (length name) 1)))
        (url-decode (subseq uri from (or (position #\& uri :start from)
                                         (length uri))))))))

(defun url-decode (string)
  (with-output-to-string (out)
    (loop with i = 0
          while (< i (length string))
          do (let ((char (char string i)))
               (cond ((and (char= char #\%) (< (+ i 2) (length string)))
                      (write-char (code-char
                                   (parse-integer string :start (1+ i)
                                                         :end (+ i 3) :radix 16))
                                  out)
                      (incf i 3))
                     ((char= char #\+) (write-char #\Space out) (incf i))
                     (t (write-char char out) (incf i)))))))

(defun read-redirect (attempt uri)
  (let ((returned (query-parameter uri "state")))
    (unless (and returned (secure-equal-p returned (attempt-state attempt)))
      (fail :state-mismatch))
    (let ((error-code (query-parameter uri "error")))
      (when error-code
        (fail :authorization-denied error-code)))
    (or (query-parameter uri "code") (fail :no-code))))

(defstruct (tokens (:conc-name tokens-))
  (access-token nil :read-only t)
  (refresh-token nil :read-only t)
  (id-token nil :read-only t)
  (claims nil :read-only t)          ; the verified identity claims
  (expires-in nil :read-only t)
  (scope nil :type list :read-only t))

(defun form-encode (pairs)
  (format nil "~{~a~^&~}"
          (loop for (name . value) in pairs
                when value
                  collect (format nil "~a=~a" (url-encode name)
                                  (url-encode value)))))

(defun post-token-request (party pairs)
  (multiple-value-bind (status body)
      (handler-case
          (hclo:http-request
           (or (party-token-endpoint party) (fail :no-token-endpoint))
           :method "POST"
           :headers '(("content-type" . "application/x-www-form-urlencoded"))
           :body (form-encode pairs)
           :timeout *http-timeout*)
        (hclo:http-error (condition)
          (fail :unreachable (princ-to-string condition))))
    (let ((parsed (parse-json body)))
      (unless parsed (fail :malformed-json "token endpoint"))
      (unless (= status 200)
        (fail :token-request-refused (gethash "error" parsed)))
      parsed)))

(defun check-identity-token (party response attempt)
  (let ((id-token (gethash "id_token" response)))
    (when id-token
      (unless (party-issuer-key party)
        (fail :no-issuer-key "cannot verify an identity token"))
      (multiple-value-bind (claims reason)
          (verify-jwt id-token (party-issuer-key party)
                      :issuer (party-issuer party)
                      :audience (party-client-id party))
        (unless claims (fail :id-token-rejected reason))
        ;; the nonce must be the one sent with the request
        (when attempt
          (let ((nonce (gethash "nonce" claims)))
            (unless (and nonce (secure-equal-p nonce (attempt-nonce attempt)))
              (fail :nonce-mismatch))))
        ;; at_hash is optional; when present it must match the access token
        (let ((at-hash (gethash "at_hash" claims))
              (access-token (gethash "access_token" response)))
          (when (and at-hash access-token)
            (let* ((digest (sha256 access-token))
                   (expected (base64url-encode
                              (subseq digest 0 (floor (length digest) 2)))))
              (unless (secure-equal-p at-hash expected)
                (fail :at-hash-mismatch)))))
        claims))))

(defun tokens-from (party response attempt)
  (make-tokens :access-token (gethash "access_token" response)
               :refresh-token (gethash "refresh_token" response)
               :id-token (gethash "id_token" response)
               :claims (check-identity-token party response attempt)
               :expires-in (gethash "expires_in" response)
               :scope (let ((scope (gethash "scope" response)))
                        (when scope
                          (remove "" (uiop:split-string scope :separator " ")
                                  :test #'equal)))))

(defun exchange-code (party attempt code)
  (tokens-from
   party
   (post-token-request
    party
    (list (cons "grant_type" "authorization_code")
          (cons "code" code)
          (cons "redirect_uri" (party-redirect-uri party))
          (cons "client_id" (party-client-id party))
          (cons "client_secret" (party-client-secret party))
          (cons "code_verifier" (attempt-verifier attempt))))
   attempt))

(defun refresh (party refresh-token &key scope)
  (tokens-from
   party
   (post-token-request
    party
    (list (cons "grant_type" "refresh_token")
          (cons "refresh_token" refresh-token)
          (cons "client_id" (party-client-id party))
          (cons "client_secret" (party-client-secret party))
          (cons "scope" (when scope (format nil "~{~a~^ ~}" scope)))))
   nil))
