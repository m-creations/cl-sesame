;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(in-suite sesame-tests)

(defparameter *client-test-port* 17930)

(defvar *test-server* nil)

(defvar *test-as* nil)

(defun client-test-url (path)
  (format nil "http://127.0.0.1:~d~a" *client-test-port* path))

(defun form-parameter (body name)
  (let* ((text (if (stringp body) body
                   (sb-ext:octets-to-string body :external-format :utf-8)))
         (start (search (format nil "~a=" name) text)))
    (when start
      (let ((from (+ start (length name) 1)))
        (sesame.client::url-decode
         (subseq text from (or (position #\& text :start from)
                               (length text))))))))

(defun start-test-provider ()
  (unless *test-server*
    (multiple-value-bind (private public) (sesame:generate-rsa-key)
      (let* ((issuer (format nil "http://127.0.0.1:~d" *client-test-port*))
             (as (sesame.provider:make-issuer :name issuer
                                              :signing-key private
                                              :kid "test-key"))
             (clients (list (sesame.provider:make-client
                             "test-client"
                             :redirect-uris (list (client-test-url "/callback"))
                             :scopes '("openid" "fhirUser" "read"))))
             (store (sesame.provider:make-memory-store))
             (server (hclo:make-server))
             (host (hclo:add-host server "default" 65535)))
        (setf *test-as* (list as clients store public))

        (hclo:register-handler
         host "/.well-known/openid-configuration"
         (lambda (req)
           (hclo:respond req 200 "OK"
                         :headers '(("content-type" . "application/json"))
                         :body (sesame:json-string
                                (sesame.provider:discovery-document
                                 as
                                 :authorization-endpoint (client-test-url "/authorize")
                                 :token-endpoint (client-test-url "/token")
                                 :jwks-uri (client-test-url "/jwks"))))))

        (hclo:register-handler
         host "/jwks"
         (lambda (req)
           (hclo:respond req 200 "OK"
                         :headers '(("content-type" . "application/json"))
                         :body (sesame:json-string
                                (sesame:jwks (list (cons "test-key" public)))))))

        ;; authorisation, with the user taken as authenticated
        (hclo:register-handler
         host "/authorize"
         (lambda (req)
           (let ((query (or (hclo:request-query req) "")))
             (flet ((p (name) (sesame.client::query-parameter
                               (format nil "?~a" query) name)))
               (multiple-value-bind (disposition a)
                   (sesame.provider:validate-authorization-request
                    :client-id (p "client_id")
                    :redirect-uri (p "redirect_uri")
                    :response-type (p "response_type")
                    :scope (p "scope")
                    :state (p "state")
                    :nonce (p "nonce")
                    :code-challenge (p "code_challenge")
                    :code-challenge-method (p "code_challenge_method")
                    :clients clients)
                 (ecase disposition
                   (:ok
                    (let ((code (sesame.provider:issue-code
                                 store a :subject "user-1"
                                 :id-token-claims '(("fhirUser" . "Practitioner/7")))))
                      (hclo:respond
                       req 302 "Found"
                       :headers (list (cons "location"
                                            (format nil "~a?code=~a&state=~a"
                                                    (sesame.provider:request-redirect-uri a)
                                                    code
                                                    (sesame.client::url-encode
                                                     (or (p "state") "")))))
                       :body "")))
                   (:reject (hclo:respond req 400 "Bad Request"
                                          :body (princ-to-string a)))
                   (:redirect (hclo:respond req 302 "Found"
                                            :headers (list (cons "location" a))
                                            :body ""))))))))

        (hclo:register-handler
         host "/token"
         (lambda (req)
           (let ((body (or (hclo:request-body req) "")))
             (flet ((p (name) (form-parameter body name)))
               (handler-case
                   (let ((grant
                           (if (equal (p "grant_type") "refresh_token")
                               (sesame.provider:refresh-tokens
                                as store
                                :refresh-token (p "refresh_token")
                                :client-id (p "client_id")
                                :scope (p "scope")
                                :clients clients)
                               (sesame.provider:exchange-code
                                as store
                                :code (p "code")
                                :client-id (p "client_id")
                                :redirect-uri (p "redirect_uri")
                                :code-verifier (p "code_verifier")
                                :clients clients))))
                     (hclo:respond
                      req 200 "OK"
                      :headers '(("content-type" . "application/json"))
                      :body (sesame:json-string
                             (sesame.provider:grant-response grant))))
                 (sesame.provider:token-error (condition)
                   (hclo:respond
                    req 400 "Bad Request"
                    :headers '(("content-type" . "application/json"))
                    :body (sesame:json-string
                           (list (cons "error"
                                       (sesame.provider:token-error-code
                                        condition)))))))))))

        (hclo:listen-on server "127.0.0.1" *client-test-port*)
        (sb-thread:make-thread (lambda () (hclo:run server))
                               :name "cl-sesame-test-server")
        (setf *test-server* server)
        ;; LISTEN-ON returns before the loop is accepting.
        (loop repeat 50
              until (ignore-errors
                     (hclo:http-request (client-test-url "/jwks")) t)
              do (sleep 0.1)))))
  *test-server*)

(defun test-party ()
  (let ((party (sesame.client:make-relying-party
                :client-id "test-client"
                :redirect-uri (client-test-url "/callback")
                :scope '("openid" "read"))))
    (sesame.client:discover
     party :issuer (format nil "http://127.0.0.1:~d" *client-test-port*))
    (sesame.client:fetch-issuer-key party :kid "test-key")
    party))

(defmacro client-error-reason-of (&body body)
  `(handler-case (progn ,@body nil)
     (sesame.client:client-error (condition)
       (sesame.client:client-error-reason condition))))

(deftest test-client-discovers-and-fetches-keys ()
  (start-test-provider)
  (let ((party (test-party)))
    (is (party-endpoint-p (sesame.client:party-authorization-endpoint party)))
    (is (party-endpoint-p (sesame.client:party-token-endpoint party)))
    (is (sesame.client:party-issuer-key party))
    (is (search "BEGIN PUBLIC KEY" (sesame.client:party-issuer-key party)))))

(defun party-endpoint-p (value)
  (and (stringp value) (eql 0 (search "http://127.0.0.1:" value))))

(deftest test-client-rejects-a-discovery-document-for-another-issuer ()
  (start-test-provider)
  (let ((party (sesame.client:make-relying-party
                :client-id "test-client"
                :redirect-uri (client-test-url "/callback"))))
    (signals sesame.client:client-error
      (sesame.client:discover party :issuer (client-test-url "/nowhere")))))

(deftest test-client-refuses-a-mismatched-state ()
  (start-test-provider)
  (let ((party (test-party)))
    (multiple-value-bind (url attempt) (sesame.client:begin-authorization party)
      (declare (ignore url))
      (is (eq :state-mismatch
              (client-error-reason-of
               (sesame.client:read-redirect
                attempt "http://x/callback?code=abc&state=not-mine"))))
      ;; And with no state at all.
      (is (eq :state-mismatch
              (client-error-reason-of
               (sesame.client:read-redirect attempt
                                            "http://x/callback?code=abc")))))))

(deftest test-client-surfaces-an-authorisation-error ()
  (start-test-provider)
  (let ((party (test-party)))
    (multiple-value-bind (url attempt) (sesame.client:begin-authorization party)
      (declare (ignore url))
      (is (eq :authorization-denied
              (client-error-reason-of
               (sesame.client:read-redirect
                attempt
                (format nil "http://x/callback?error=access_denied&state=~a"
                        (sesame.client::url-encode
                         (sesame.client:attempt-state attempt))))))))))

(deftest test-client-authorization-url-is-well-formed ()
  (start-test-provider)
  (let ((party (test-party)))
    (multiple-value-bind (url attempt) (sesame.client:begin-authorization party)
      (is (search "response_type=code" url))
      (is (search "client_id=test-client" url))
      (is (search "code_challenge_method=S256" url))
      ;; the challenge is the digest of the verifier
      (is (search (sesame:base64url-encode
                   (sesame:sha256 (sesame.client:attempt-verifier attempt)))
                  url))
      (is (not (search (sesame.client:attempt-verifier attempt) url)))
      ;; Each attempt is its own.
      (multiple-value-bind (url2 attempt2) (sesame.client:begin-authorization party)
        (declare (ignore url2))
        (is (not (equal (sesame.client:attempt-state attempt)
                        (sesame.client:attempt-state attempt2))))
        (is (not (equal (sesame.client:attempt-nonce attempt)
                        (sesame.client:attempt-nonce attempt2))))))))

(defun issue-code-for (party attempt &key (nonce nil nonce-supplied))
  (destructuring-bind (as clients store public) *test-as*
    (declare (ignore as public))
    (multiple-value-bind (disposition request)
        (sesame.provider:validate-authorization-request
         :client-id "test-client"
         :redirect-uri (sesame.client:party-redirect-uri party)
         :response-type "code"
         :scope "openid read"
         :state (sesame.client:attempt-state attempt)
         :nonce (if nonce-supplied nonce (sesame.client:attempt-nonce attempt))
         :code-challenge (sesame:base64url-encode
                          (sesame:sha256 (sesame.client:attempt-verifier attempt)))
         :code-challenge-method "S256"
         :clients clients)
      (is (eq :ok disposition))
      (sesame.provider:issue-code
       store request :subject "user-1"
       :id-token-claims (list (cons "fhirUser" "Practitioner/7"))))))

(deftest test-client-exchanges-a-code-over-http ()
  (start-test-provider)
  (let* ((party (test-party))
         (attempt (nth-value 1 (sesame.client:begin-authorization party)))
         (code (issue-code-for party attempt))
         (tokens (sesame.client:exchange-code party attempt code)))
    (is (sesame.client:tokens-access-token tokens))
    (is (sesame.client:tokens-refresh-token tokens))
    (is (sesame.client:tokens-id-token tokens))
    (is (equal '("openid" "read") (sesame.client:tokens-scope tokens)))
    ;; The identity claims come back verified, not merely decoded.
    (let ((claims (sesame.client:tokens-claims tokens)))
      (is (hash-table-p claims))
      (is (string= "user-1" (gethash "sub" claims)))
      (is (string= "Practitioner/7" (gethash "fhirUser" claims)))
      (is (string= "test-client" (gethash "aud" claims))))))

(deftest test-client-refuses-an-identity-token-for-another-nonce ()
  (start-test-provider)
  (let* ((party (test-party))
         (attempt (nth-value 1 (sesame.client:begin-authorization party)))
         (code (issue-code-for party attempt :nonce "somebody-elses-nonce")))
    (is (eq :nonce-mismatch
            (client-error-reason-of
              (sesame.client:exchange-code party attempt code))))))

(deftest test-client-refuses-a-code-it-did-not-earn ()
  (start-test-provider)
  (let* ((party (test-party))
         (attempt (nth-value 1 (sesame.client:begin-authorization party)))
         (other (nth-value 1 (sesame.client:begin-authorization party)))
         (code (issue-code-for party attempt)))
    ;; OTHER has a different verifier, so the exchange cannot succeed.
    (is (eq :token-request-refused
            (client-error-reason-of
              (sesame.client:exchange-code party other code))))))

(deftest test-client-refreshes ()
  (start-test-provider)
  (let* ((party (test-party))
         (attempt (nth-value 1 (sesame.client:begin-authorization party)))
         (code (issue-code-for party attempt))
         (first (sesame.client:exchange-code party attempt code))
         (second (sesame.client:refresh
                  party (sesame.client:tokens-refresh-token first))))
    (is (sesame.client:tokens-access-token second))
    (is (not (equal (sesame.client:tokens-refresh-token first)
                    (sesame.client:tokens-refresh-token second))))
    ;; replaying the spent token ends the family
    (is (eq :token-request-refused
            (client-error-reason-of
              (sesame.client:refresh
               party (sesame.client:tokens-refresh-token first)))))))
