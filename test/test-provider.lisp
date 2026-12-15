;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(in-suite sesame-tests)

(defparameter +redirect+ "https://app.example/callback")

(defparameter +other-redirect+ "https://other.example/callback")

(defun test-clients ()
  (list (sesame.provider:make-client
         "app"
         :redirect-uris (list +redirect+ "https://app.example/second")
         :scopes '("read" "write" "openid"))
        (sesame.provider:make-client
         "confidential-app"
         :redirect-uris (list +other-redirect+)
         :scopes '("read")
         :confidential-p t
         :secret-hash (sesame:hash-password "s3cret" :iterations 1000))
        (sesame.provider:make-client
         "evil"
         :redirect-uris (list "https://evil.example/callback")
         :scopes '("read"))))

(defparameter +token-endpoint+ "https://issuer.example/token")

(defun test-issuer ()
  (sesame.provider:make-issuer
   :name "https://issuer.example"
   :signing-key (private-key)
   :kid "key-1"
   :token-endpoint +token-endpoint+))

(defun verifier ()
  (let ((verifier (sesame:random-token 32)))
    (values verifier (sesame:base64url-encode (sesame:sha256 verifier)))))

(defun authorize (&rest overrides)
  (multiple-value-bind (verifier challenge) (verifier)
    (declare (ignore verifier))
    (apply #'sesame.provider:validate-authorization-request
           (append overrides
                   (list :client-id "app"
                         :redirect-uri +redirect+
                         :response-type "code"
                         :scope "read openid"
                         :state "xyz"
                         :code-challenge challenge
                         :code-challenge-method "S256"
                         :clients (test-clients))))))

(defmacro refused ((&rest bindings) &body body)
  (declare (ignore bindings))
  `(handler-case (progn ,@body nil)
     (sesame.provider:token-error (condition)
       (sesame.provider:token-error-code condition))))

(deftest test-authorize-accepts-a-well-formed-request ()
  (multiple-value-bind (disposition request) (authorize)
    (is (eq :ok disposition))
    (is (string= +redirect+ (sesame.provider:request-redirect-uri request)))
    (is (equal '("read" "openid") (sesame.provider:request-scope request)))
    (is (string= "xyz" (sesame.provider:request-state request)))))

(deftest test-authorize-refuses-to-redirect-to-an-unregistered-uri ()
  (dolist (uri (list "https://evil.example/callback"
                     ;; each of these is a relaxation
                     (concatenate 'string +redirect+ ".evil.example")
                     (concatenate 'string +redirect+ "/../evil")
                     (concatenate 'string +redirect+ "?next=//evil.example")
                     (concatenate 'string +redirect+ "#@evil.example")
                     (concatenate 'string +redirect+ "@evil.example")
                     (concatenate 'string +redirect+ "/")
                     (string-upcase +redirect+)
                     "http://app.example/callback"
                     nil))
    (multiple-value-bind (disposition reason) (authorize :redirect-uri uri)
      (is (eq :reject disposition) "expected ~s to be rejected outright" uri)
      (is (eq :redirect-uri-mismatch reason)))))

(deftest test-authorize-rejects-an-unknown-client ()
  (multiple-value-bind (disposition reason) (authorize :client-id "nobody")
    (is (eq :reject disposition))
    (is (eq :unknown-client reason)))
  (multiple-value-bind (disposition reason) (authorize :client-id nil)
    (is (eq :reject disposition))
    (is (eq :unknown-client reason))))

(deftest test-authorize-requires-pkce ()
  (multiple-value-bind (disposition error) (authorize :code-challenge nil)
    (is (eq :redirect disposition))
    (is (string= "invalid_request" error))))

(deftest test-authorize-refuses-the-plain-pkce-method ()
  (dolist (method '("plain" "PLAIN" "S1" "" nil))
    (multiple-value-bind (disposition error)
        (authorize :code-challenge-method method)
      (is (eq :redirect disposition) "expected ~s to be refused" method)
      (is (string= "invalid_request" error)))))

(deftest test-authorize-rejects-other-response-types ()
  (dolist (type '("token" "id_token" "code token" "" nil))
    (multiple-value-bind (disposition error) (authorize :response-type type)
      (is (eq :redirect disposition) "expected ~s to be refused" type)
      (is (string= "unsupported_response_type" error)))))

(deftest test-authorize-narrows-scope-to-the-registration ()
  (multiple-value-bind (disposition request)
      (authorize :scope "read write admin delete")
    (is (eq :ok disposition))
    (is (equal '("read" "write") (sesame.provider:request-scope request)))))

(deftest test-error-redirect-is-well-formed ()
  (let ((uri (sesame.provider:redirect-uri-for-error
              +redirect+ "invalid_request" "a b&c")))
    (is (search "error=invalid_request" uri))
    ;; the state comes back percent-encoded
    (is (search "state=a%20b%26c" uri))
    (is (eql 0 (search +redirect+ uri))))
  (let ((uri (sesame.provider:redirect-uri-for-error
              "https://app.example/cb?already=1" "x" nil)))
    (is (search "?already=1&error=x" uri))))

(defun granted (&key (scope "read openid"))
  (multiple-value-bind (verifier challenge) (verifier)
    (multiple-value-bind (disposition request)
        (sesame.provider:validate-authorization-request
         :client-id "app" :redirect-uri +redirect+ :response-type "code"
         :scope scope :state "xyz"
         :code-challenge challenge :code-challenge-method "S256"
         :clients (test-clients))
      (is (eq :ok disposition))
      (let ((store (sesame.provider:make-memory-store)))
        (values (sesame.provider:issue-code store request :subject "user-1")
                verifier store (test-issuer))))))

(defun exchange (code verifier store issuer &rest overrides)
  (apply #'sesame.provider:exchange-code issuer store
         (append overrides
                 (list :code code
                       :client-id "app"
                       :redirect-uri +redirect+
                       :code-verifier verifier
                       :clients (test-clients)))))

(deftest test-code-exchange-round-trip ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let ((grant (exchange code verifier store issuer)))
      (is (sesame.provider:grant-access-token grant))
      (is (sesame.provider:grant-refresh-token grant))
      (is (equal '("read" "openid") (sesame.provider:grant-scope grant)))
      ;; the access token verifies against the published key
      (let ((claims (sesame:verify-jwt (sesame.provider:grant-access-token grant)
                                       (public-key)
                                       :issuer "https://issuer.example")))
        (is (hash-table-p claims))
        (is (string= "user-1" (gethash "sub" claims)))
        (is (string= "read openid" (gethash "scope" claims)))
        ;; the audience is the resource server
        (is (string= "https://issuer.example" (gethash "aud" claims)))))))

(deftest test-a-code-cannot-be-replayed ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (is (exchange code verifier store issuer))
    (is (string= "invalid_grant"
                 (refused () (exchange code verifier store issuer))))
    (is (string= "invalid_grant"
                 (refused () (exchange "never-existed" verifier store issuer))))))

(deftest test-a-failed-exchange-still-spends-the-code ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (is (string= "invalid_grant"
                 (refused () (exchange code "wrong-verifier" store issuer))))
    (is (string= "invalid_grant"
                 (refused () (exchange code verifier store issuer))))))

(deftest test-code-exchange-requires-the-right-verifier ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (declare (ignore verifier))
    (is (string= "invalid_grant"
                 (refused () (exchange code (sesame:random-token) store issuer)))))
  ;; Omitting it entirely is a downgrade attempt, not an oversight.
  (multiple-value-bind (code verifier store issuer) (granted)
    (declare (ignore verifier))
    (is (string= "invalid_grant"
                 (refused () (exchange code nil store issuer))))))

(deftest test-a-code-is-bound-to-the-client-it-was-issued-to ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (is (string= "invalid_grant"
                 (refused ()
                   (exchange code verifier store issuer :client-id "evil"))))))

(deftest test-a-code-is-bound-to-its-redirect-uri ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (is (string= "invalid_grant"
                 (refused ()
                   (exchange code verifier store issuer
                             :redirect-uri "https://app.example/second"))))))

(deftest test-code-exchange-rejects-an-unknown-client ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (is (string= "invalid_client"
                 (refused ()
                   (exchange code verifier store issuer :client-id "nobody"))))))

(deftest test-a-code-expires ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let ((sesame:*clock*
            (let ((later (+ (sesame:now)
                            (sesame.provider:issuer-code-lifetime issuer)
                            1)))
              (constantly later))))
      (is (string= "invalid_grant"
                   (refused () (exchange code verifier store issuer)))))))

(deftest test-confidential-clients-must-authenticate ()
  (let* ((store (sesame.provider:make-memory-store))
         (issuer (test-issuer))
         (arguments (list :code "x" :client-id "confidential-app"
                          :redirect-uri +other-redirect+
                          :code-verifier "v" :clients (test-clients))))
    ;; no secret and a wrong secret both fail as client authentication
    (is (string= "invalid_client"
                 (refused () (apply #'sesame.provider:exchange-code
                                    issuer store arguments))))
    (is (string= "invalid_client"
                 (refused () (apply #'sesame.provider:exchange-code
                                    issuer store
                                    :client-secret "wrong" arguments))))
    ;; with the right secret it fails at the code
    (is (string= "invalid_grant"
                 (refused () (apply #'sesame.provider:exchange-code
                                    issuer store
                                    :client-secret "s3cret" arguments))))))

(defun refresh (issuer store token &rest overrides)
  (apply #'sesame.provider:refresh-tokens issuer store
         (append overrides
                 (list :refresh-token token
                       :client-id "app"
                       :clients (test-clients)))))

(deftest test-refresh-rotates ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let* ((first (exchange code verifier store issuer))
           (second (refresh issuer store
                            (sesame.provider:grant-refresh-token first))))
      (is (sesame.provider:grant-access-token second))
      ;; the refresh token must have changed
      (is (not (string= (sesame.provider:grant-refresh-token first)
                        (sesame.provider:grant-refresh-token second))))
      (is (equal '("read" "openid") (sesame.provider:grant-scope second))))))

(deftest test-refresh-reuse-revokes-the-whole-family ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let* ((first (exchange code verifier store issuer))
           (old (sesame.provider:grant-refresh-token first))
           (second (refresh issuer store old))
           (current (sesame.provider:grant-refresh-token second)))
      ;; The attacker replays the token the client already rotated.
      (is (string= "invalid_grant" (refused () (refresh issuer store old))))
      ;; the client's current token is dead too
      (is (string= "invalid_grant" (refused () (refresh issuer store current)))))))

(deftest test-refresh-is-bound-to-its-client ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let ((grant (exchange code verifier store issuer)))
      (is (string= "invalid_grant"
                   (refused ()
                     (refresh issuer store
                              (sesame.provider:grant-refresh-token grant)
                              :client-id "evil")))))))

(deftest test-refresh-may-narrow-scope-but-not-widen-it ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let* ((grant (exchange code verifier store issuer))
           (narrowed (refresh issuer store
                              (sesame.provider:grant-refresh-token grant)
                              :scope "read")))
      (is (equal '("read") (sesame.provider:grant-scope narrowed))))
    ;; Asking for more than was granted yields only what overlaps.
    (multiple-value-bind (code verifier store issuer) (granted :scope "read")
      (let* ((grant (exchange code verifier store issuer))
             (widened (refresh issuer store
                               (sesame.provider:grant-refresh-token grant)
                               :scope "read write")))
        (is (equal '("read") (sesame.provider:grant-scope widened)))))))

(deftest test-refresh-rejects-an-unknown-token ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (declare (ignore code verifier))
    (is (string= "invalid_grant" (refused () (refresh issuer store "nonsense"))))
    (is (string= "invalid_grant" (refused () (refresh issuer store nil))))))

(deftest test-grant-response-shape ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let* ((grant (exchange code verifier store issuer))
           (parsed (sesame:parse-json
                    (sesame:json-octets
                     (sesame.provider:grant-response grant)))))
      (is (string= "Bearer" (gethash "token_type" parsed)))
      (is (eql 3600 (gethash "expires_in" parsed)))
      (is (string= "read openid" (gethash "scope" parsed)))
      (is (gethash "access_token" parsed))
      (is (gethash "refresh_token" parsed)))))

(deftest test-scope-splitting ()
  (is (equal '("a" "b") (sesame.provider:split-scope "a b")))
  (is (equal '("a" "b") (sesame.provider:split-scope "  a   b  ")))
  (is (null (sesame.provider:split-scope "")))
  (is (null (sesame.provider:split-scope nil)))
  (is (string= "a b" (sesame.provider:join-scope '("a" "b")))))

(defun granted-openid (&key (scope "read openid") (nonce "n-once"))
  (multiple-value-bind (verifier challenge) (verifier)
    (multiple-value-bind (disposition request)
        (sesame.provider:validate-authorization-request
         :client-id "app" :redirect-uri +redirect+ :response-type "code"
         :scope scope :state "xyz" :nonce nonce
         :code-challenge challenge :code-challenge-method "S256"
         :clients (test-clients))
      (is (eq :ok disposition))
      (let ((store (sesame.provider:make-memory-store)))
        (values (sesame.provider:issue-code store request :subject "user-1")
                verifier store (test-issuer))))))

(deftest test-id-token-is-issued-for-the-openid-scope ()
  (multiple-value-bind (code verifier store issuer) (granted-openid)
    (let* ((grant (exchange code verifier store issuer))
           (id-token (sesame.provider:grant-id-token grant)))
      (is id-token)
      (let ((claims (sesame:verify-jwt id-token (public-key)
                                       :issuer "https://issuer.example"
                                       ;; the audience is the client
                                       :audience "app")))
        (is (hash-table-p claims))
        (is (string= "user-1" (gethash "sub" claims)))
        (is (string= "n-once" (gethash "nonce" claims)))
        (is (integerp (gethash "auth_time" claims)))))))

(deftest test-no-id-token-without-the-openid-scope ()
  (multiple-value-bind (code verifier store issuer) (granted :scope "read")
    (let ((grant (exchange code verifier store issuer)))
      (is (null (sesame.provider:grant-id-token grant))))))

(deftest test-id-token-carries-at-hash ()
  (multiple-value-bind (code verifier store issuer) (granted-openid)
    (let* ((grant (exchange code verifier store issuer))
           (claims (sesame:verify-jwt (sesame.provider:grant-id-token grant)
                                      (public-key)))
           (expected (sesame.provider:access-token-hash
                      (sesame.provider:grant-access-token grant))))
      (is (string= expected (gethash "at_hash" claims)))
      ;; Half a SHA-256 digest, base64url encoded.
      (is (= 16 (length (sesame:base64url-decode (gethash "at_hash" claims)))))
      ;; And it really is bound: another token hashes differently.
      (is (not (string= expected
                        (sesame.provider:access-token-hash "something else")))))))

(deftest test-nonce-is-echoed-only-when-sent ()
  (multiple-value-bind (code verifier store issuer) (granted-openid :nonce nil)
    (let ((claims (sesame:verify-jwt
                   (sesame.provider:grant-id-token
                    (exchange code verifier store issuer))
                   (public-key))))
      (is (null (gethash "nonce" claims))))))

(deftest test-refreshed-id-token-drops-the-nonce ()
  (multiple-value-bind (code verifier store issuer) (granted-openid)
    (let* ((first (exchange code verifier store issuer))
           (second (refresh issuer store
                            (sesame.provider:grant-refresh-token first)))
           (claims (sesame:verify-jwt (sesame.provider:grant-id-token second)
                                      (public-key))))
      (is (sesame.provider:grant-id-token second))
      (is (null (gethash "nonce" claims)))
      ;; auth_time still reports when the user actually authenticated.
      (is (integerp (gethash "auth_time" claims))))))

(deftest test-replaying-a-code-revokes-what-it-produced ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let ((grant (exchange code verifier store issuer)))
      (is (sesame.provider:grant-refresh-token grant))
      ;; The replay.
      (is (string= "invalid_grant"
                   (refused () (exchange code verifier store issuer))))
      ;; the refresh token of the first exchange is worthless now
      (is (string= "invalid_grant"
                   (refused ()
                     (refresh issuer store
                              (sesame.provider:grant-refresh-token grant))))))))

(deftest test-an-unknown-code-revokes-nothing ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let ((grant (exchange code verifier store issuer)))
      (is (string= "invalid_grant"
                   (refused () (exchange "never-existed" verifier store issuer))))
      (is (sesame.provider:grant-access-token
           (refresh issuer store
                    (sesame.provider:grant-refresh-token grant)))))))

(deftest test-discovery-document-advertises-only-what-exists ()
  (let* ((document (sesame.provider:discovery-document
                    (test-issuer)
                    :authorization-endpoint "https://issuer.example/authorize"
                    :token-endpoint "https://issuer.example/token"
                    :jwks-uri "https://issuer.example/jwks"))
         (parsed (sesame:parse-json (sesame:json-octets document))))
    (is (string= "https://issuer.example" (gethash "issuer" parsed)))
    (is (equalp #("code") (gethash "response_types_supported" parsed)))
    (is (equalp #("RS256")
                (gethash "id_token_signing_alg_values_supported" parsed)))
    ;; S256 alone
    (is (equalp #("S256") (gethash "code_challenge_methods_supported" parsed)))
    ;; no userinfo endpoint was given: the key is absent
    (is (null (nth-value 1 (gethash "userinfo_endpoint" parsed))))))

(defvar *rotation-keys* nil)

(defun rotation-keys ()
  (or *rotation-keys*
      (setf *rotation-keys* (multiple-value-list (sesame:generate-rsa-key)))))

(defun rotating-issuer ()
  (sesame.provider:make-issuer
   :name "https://issuer.example"
   :signing-key (first (rotation-keys))
   :kid "key-2"
   :public-key (second (rotation-keys))
   :retired-keys (list (cons "key-1" (public-key)))))

(deftest test-a-key-set-publishes-every-key-a-verifier-may-need ()
  (let* ((document (sesame:parse-json
                    (sesame:json-octets
                     (sesame.provider:issuer-jwks (rotating-issuer)))))
         (keys (gethash "keys" document)))
    (is (= 2 (length keys)))
    ;; the active key comes first
    (is (string= "key-2" (gethash "kid" (aref keys 0))))
    (is (string= "key-1" (gethash "kid" (aref keys 1))))))

(deftest test-a-token-from-before-a-rotation-still-verifies ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let* ((old-token (sesame.provider:grant-access-token
                       (exchange code verifier store issuer)))
           (rotated (rotating-issuer))
           (kid (sesame:jwt-kid old-token)))
      (is (string= "key-1" kid))
      (is (hash-table-p
           (sesame:verify-jwt old-token
                              (sesame.provider:issuer-verification-key
                               rotated kid)))))))

(deftest test-a-token-naming-no-key-is-verified-against-the-active-one ()
  (let ((rotated (rotating-issuer)))
    (is (string= (cdr (sesame.provider:issuer-active-key rotated))
                 (sesame.provider:issuer-verification-key rotated nil)))
    (is (null (sesame.provider:issuer-verification-key rotated "no-such-key")))))

(deftest test-an-issuer-derives-its-public-key-when-not-given-one ()
  (is (string= (public-key)
               (cdr (sesame.provider:issuer-active-key (test-issuer))))))

(deftest test-userinfo-reports-the-subject-and-nothing-invented ()
  (let ((response (sesame.provider:userinfo-response
                   "user-1" :claims '(("fhirUser" . "https://ex/Patient/1")))))
    (is (string= "user-1" (cdr (assoc "sub" response :test #'string=))))
    (is (string= "https://ex/Patient/1"
                 (cdr (assoc "fhirUser" response :test #'string=))))
    ;; Nothing beyond what was granted.
    (is (= 2 (length response)))))

(deftest test-userinfo-refuses-to-answer-about-nobody ()
  (is (string= "invalid_token"
               (refused () (sesame.provider:userinfo-response nil)))))

(deftest test-discovery-advertises-userinfo-when-there-is-one ()
  (let ((parsed (sesame:parse-json
                 (sesame:json-octets
                  (sesame.provider:discovery-document
                   (test-issuer)
                   :authorization-endpoint "https://issuer.example/authorize"
                   :token-endpoint "https://issuer.example/token"
                   :jwks-uri "https://issuer.example/jwks"
                   :userinfo-endpoint "https://issuer.example/userinfo")))))
    (is (string= "https://issuer.example/userinfo"
                 (gethash "userinfo_endpoint" parsed)))))

(defun no-pkce-clients ()
  (list (sesame.provider:make-client
         "legacy"
         :redirect-uris (list +redirect+)
         :scopes '("read" "openid")
         :confidential-p t
         :secret-hash (sesame:hash-password "l3gacy" :iterations 1000)
         :require-pkce nil)))

(defun authorize-legacy (&rest overrides)
  (apply #'sesame.provider:validate-authorization-request
         (append overrides
                 (list :client-id "legacy"
                       :redirect-uri +redirect+
                       :response-type "code"
                       :scope "read openid"
                       :state "xyz"
                       :clients (no-pkce-clients)))))

(deftest test-pkce-is-required-unless-the-registration-says-otherwise ()
  (multiple-value-bind (disposition error) (authorize :code-challenge nil
                                                      :code-challenge-method nil)
    (is (eq :redirect disposition))
    (is (string= "invalid_request" error)))
  (is (eq :ok (authorize-legacy))))

(deftest test-a-challenge-that-is-sent-must-be-one-we-implement ()
  (multiple-value-bind (disposition error)
      (authorize-legacy :code-challenge "whatever"
                        :code-challenge-method "plain")
    (is (eq :redirect disposition))
    (is (string= "invalid_request" error))))

(deftest test-a-code-issued-without-a-challenge-refuses-a-verifier ()
  (multiple-value-bind (disposition request) (authorize-legacy)
    (is (eq :ok disposition))
    (let* ((store (sesame.provider:make-memory-store))
           (issuer (test-issuer))
           (code (sesame.provider:issue-code store request :subject "user-1")))
      (is (string= "invalid_grant"
                   (refused ()
                     (sesame.provider:exchange-code
                      issuer store :code code :client-id "legacy"
                      :client-secret "l3gacy"
                      :redirect-uri +redirect+ :code-verifier "made-up"
                      :clients (no-pkce-clients)))))))
  ;; And without one it works.
  (multiple-value-bind (disposition request) (authorize-legacy)
    (let* ((store (sesame.provider:make-memory-store))
           (issuer (test-issuer))
           (code (sesame.provider:issue-code store request :subject "user-1")))
      (is (sesame.provider:grant-access-token
           (sesame.provider:exchange-code
            issuer store :code code :client-id "legacy"
            :client-secret "l3gacy"
            :redirect-uri +redirect+ :clients (no-pkce-clients)))))))

(deftest test-a-code-issued-with-a-challenge-always-needs-its-verifier ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (declare (ignore verifier))
    (is (string= "invalid_grant"
                 (refused ()
                   (sesame.provider:exchange-code
                    issuer store :code code :client-id "app"
                    :redirect-uri +redirect+ :clients (test-clients)))))))

(defun at-time (seconds thunk)
  (let* ((base (sesame:now))
         (sesame:*clock* (lambda () (+ base seconds))))
    (funcall thunk)))

(deftest test-presenting-another-clients-refresh-token-revokes-the-family ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let ((token (sesame.provider:grant-refresh-token
                  (exchange code verifier store issuer))))
      (is (string= "invalid_grant"
                   (refused ()
                     (sesame.provider:refresh-tokens
                      issuer store
                      :refresh-token token
                      :client-id "confidential-app"
                      :client-secret "s3cret"
                      :clients (test-clients)))))
      ;; the family is gone from the store
      (is (zerop (family-records store))))))

(defun family-records (store &optional family)
  (let ((count 0))
    (maphash (lambda (token record)
               (declare (ignore token))
               (when (or (null family) (equal family (getf record :family)))
                 (incf count)))
             (sesame.provider::store-refreshes store))
    count))

(deftest test-an-expired-refresh-token-revokes-the-family ()
  (multiple-value-bind (code verifier store issuer) (granted)
    (let* ((first (exchange code verifier store issuer))
           (second (refresh issuer store
                            (sesame.provider:grant-refresh-token first)))
           (fresh (sesame.provider:grant-refresh-token second)))
      ;; the family has a spent record and a live one
      (is (= 2 (family-records store)))
      (at-time (+ (sesame.provider:issuer-refresh-token-lifetime issuer) 60)
               (lambda ()
                 (is (string= "invalid_grant"
                              (refused () (refresh issuer store fresh))))
                 (is (zerop (family-records store))))))))

(deftest test-a-record-is-not-swept-while-its-token-is-still-valid ()
  (let* ((store (sesame.provider:make-memory-store))
         (issued (sesame:now))
         (long (* 60 60 24 60)))          ; twice the retention window
    (sesame.provider:store-refresh store "long-lived"
                                   (list :client-id "app"
                                         :family "f1"
                                         :issued-at issued
                                         :expires-at (+ issued long)))
    ;; Spend it, so a replay has something to find.
    (is (sesame.provider:redeem-refresh store "long-lived"))
    ;; a write past the old cutoff triggers the sweep
    (at-time (* 60 60 24 45)
             (lambda ()
               (sesame.provider:store-refresh store "later"
                                              (list :issued-at (sesame:now)
                                                    :family "f2"))
               ;; the replay is still recognised and names the family
               (multiple-value-bind (record spent)
                   (sesame.provider:redeem-refresh store "long-lived")
                 (is (null record))
                 (is (equal "f1" (getf spent :family))))))))

(deftest test-an-assertion-may-not-live-for-ever ()
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion (assertion :lifetime (* 60 60 24 365))))))
  ;; Inside the bound it is fine.
  (is (sesame.provider:grant-access-token
       (backend-grant :client-assertion (assertion :lifetime 120)))))

(deftest test-a-client-is-not-issued-a-code-it-could-never-redeem ()
  (multiple-value-bind (verifier challenge) (verifier)
    (declare (ignore verifier))
    (multiple-value-bind (disposition error)
        (sesame.provider:validate-authorization-request
         :client-id "loader" :redirect-uri +redirect+ :response-type "code"
         :scope "read" :state "xyz"
         :code-challenge challenge :code-challenge-method "S256"
         :clients (list (sesame.provider:make-client
                         "loader"
                         :redirect-uris (list +redirect+)
                         :scopes '("read")
                         :confidential-p t
                         :secret-hash (sesame:hash-password "x" :iterations 1000)
                         :grant-types '("client_credentials"))))
      (is (eq :redirect disposition))
      (is (string= "unauthorized_client" error)))))

(deftest test-a-public-client-cannot-be-registered-without-pkce ()
  (is (nth-value 1 (ignore-errors
                    (sesame.provider:make-client
                     "reckless"
                     :redirect-uris (list +redirect+)
                     :require-pkce nil))))
  ;; Confidential with PKCE off is allowed: the secret is still there.
  (is (sesame.provider:make-client
       "deliberate"
       :redirect-uris (list +redirect+)
       :confidential-p t
       :secret-hash (sesame:hash-password "x" :iterations 1000)
       :require-pkce nil)))
