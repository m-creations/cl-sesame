;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(in-suite sesame-tests)

(defvar *client-keys* nil)

(defun client-keys ()
  (or *client-keys*
      (setf *client-keys* (multiple-value-list (sesame:generate-rsa-key)))))

(defun client-private-key () (first (client-keys)))

(defun client-public-key () (second (client-keys)))

(defparameter +backend-scopes+ '("system/Patient.rs" "system/Observation.rs"))

(defun backend-clients ()
  (list (sesame.provider:make-client
         "loader"
         :scopes +backend-scopes+
         :confidential-p t
         :grant-types '("client_credentials")
         :keys (list (cons "client-key-1" (client-public-key))))
        ;; the same grant, authenticated by a shared secret
        (sesame.provider:make-client
         "secret-loader"
         :scopes +backend-scopes+
         :confidential-p t
         :grant-types '("client_credentials")
         :secret-hash (sesame:hash-password "b4ckend" :iterations 1000))
        ;; Registered for the interactive flow only.
        (sesame.provider:make-client
         "interactive"
         :redirect-uris (list +redirect+)
         :scopes +backend-scopes+
         :confidential-p t
         :secret-hash (sesame:hash-password "s3cret" :iterations 1000))
        ;; Confidential in name only: no secret, no keys.
        (sesame.provider:make-client
         "public-loader"
         :scopes +backend-scopes+
         :grant-types '("client_credentials"))))

(defun assertion (&key (client-id "loader")
                       (audience "https://issuer.example/token")
                       (subject client-id)
                       (jti (sesame:random-token 16))
                       (key (client-private-key))
                       (kid "client-key-1")
                       (lifetime 300))
  (let ((issued-at (sesame:now)))
    (sesame:encode-jwt (list (cons "iss" client-id)
                             (cons "sub" subject)
                             (cons "aud" audience)
                             (cons "jti" jti)
                             (cons "iat" issued-at)
                             (cons "exp" (+ issued-at lifetime)))
                       key
                       :kid kid)))

(defun backend-grant (&rest overrides)
  (let ((store (or (getf overrides :store)
                   (sesame.provider:make-memory-store))))
    (remf overrides :store)
    (apply #'sesame.provider:client-credentials-grant
           (test-issuer) store
           (append overrides
                   (list :client-id "loader"
                         :client-assertion (assertion)
                         :client-assertion-type
                         sesame.provider:+jwt-bearer-assertion-type+
                         :scope "system/Patient.rs"
                         :clients (backend-clients))))))

(deftest test-client-credentials-issues-an-access-token ()
  (let ((grant (backend-grant)))
    (is (sesame.provider:grant-access-token grant))
    (is (equal '("system/Patient.rs") (sesame.provider:grant-scope grant)))
    (let ((claims (sesame:verify-jwt (sesame.provider:grant-access-token grant)
                                     (public-key)
                                     :issuer "https://issuer.example")))
      (is (hash-table-p claims))
      ;; The client is the subject. There is nobody else it could be.
      (is (string= "loader" (gethash "sub" claims)))
      (is (string= "system/Patient.rs" (gethash "scope" claims))))))

(deftest test-client-credentials-issues-no-refresh-token ()
  (is (null (sesame.provider:grant-refresh-token (backend-grant)))))

(deftest test-client-credentials-issues-no-id-token ()
  (let ((clients (list (sesame.provider:make-client
                        "loader"
                        :scopes (cons "openid" +backend-scopes+)
                        :confidential-p t
                        :grant-types '("client_credentials")
                        :keys (list (cons "client-key-1"
                                          (client-public-key)))))))
    (is (null (sesame.provider:grant-id-token
               (backend-grant :scope "openid system/Patient.rs"
                              :clients clients))))))

(deftest test-client-credentials-narrows-to-the-registration ()
  (is (equal '("system/Patient.rs")
             (sesame.provider:grant-scope
              (backend-grant :scope "system/Patient.rs system/Encounter.rs")))))

(deftest test-client-credentials-refuses-a-scope-it-cannot-grant ()
  (is (string= "invalid_scope"
               (refused () (backend-grant :scope "system/Encounter.rs")))))

(deftest test-client-credentials-refuses-an-unregistered-grant ()
  (is (string= "unauthorized_client"
               (refused () (backend-grant :client-id "interactive"
                                          :client-secret "s3cret"
                                          :client-assertion nil
                                          :client-assertion-type nil)))))

(deftest test-client-credentials-refuses-a-public-client ()
  (is (string= "invalid_client"
               (refused () (backend-grant :client-id "public-loader"
                                          :client-assertion nil
                                          :client-assertion-type nil)))))

(deftest test-client-credentials-by-shared-secret ()
  (is (sesame.provider:grant-access-token
       (backend-grant :client-id "secret-loader"
                      :client-secret "b4ckend"
                      :client-assertion nil
                      :client-assertion-type nil)))
  (is (string= "invalid_client"
               (refused () (backend-grant :client-id "secret-loader"
                                          :client-secret "wrong"
                                          :client-assertion nil
                                          :client-assertion-type nil)))))

(deftest test-assertion-requires-the-declared-type ()
  (is (string= "invalid_client"
               (refused () (backend-grant :client-assertion-type nil))))
  (is (string= "invalid_client"
               (refused () (backend-grant :client-assertion-type
                                          "urn:example:other")))))

(deftest test-assertion-must-be-signed-by-a-registered-key ()
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion (assertion :key (private-key)))))))

(deftest test-assertion-with-an-unknown-kid-is-not-guessed-at ()
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion (assertion :kid "no-such-key"))))))

(deftest test-assertion-must-address-this-server ()
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion
                            (assertion :audience "https://other.example/token")))))
  ;; the issuer identifier is accepted beside the token endpoint
  (is (sesame.provider:grant-access-token
       (backend-grant :client-assertion
                      (assertion :audience "https://issuer.example")))))

(deftest test-assertion-issuer-and-subject-must-be-the-client ()
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion (assertion :subject "someone-else")))))
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion
                            (assertion :client-id "interactive"))))))

(deftest test-assertion-cannot-be-replayed ()
  (let ((store (sesame.provider:make-memory-store))
        (assertion (assertion)))
    (is (sesame.provider:grant-access-token
         (backend-grant :store store :client-assertion assertion)))
    (is (string= "invalid_client"
                 (refused () (backend-grant :store store
                                            :client-assertion assertion))))))

(deftest test-assertion-without-a-jti-is-refused ()
  (let ((issued-at (sesame:now)))
    (is (string= "invalid_client"
                 (refused ()
                   (backend-grant
                    :client-assertion
                    (sesame:encode-jwt
                     (list (cons "iss" "loader") (cons "sub" "loader")
                           (cons "aud" "https://issuer.example/token")
                           (cons "iat" issued-at)
                           (cons "exp" (+ issued-at 300)))
                     (client-private-key) :kid "client-key-1")))))))

(deftest test-expired-assertion-is-refused ()
  (is (string= "invalid_client"
               (refused () (backend-grant
                            :client-assertion (assertion :lifetime -3600))))))

(deftest test-a-secret-does-not-authenticate-a-key-registered-client ()
  (is (string= "invalid_client"
               (refused () (backend-grant :client-assertion nil
                                          :client-assertion-type nil
                                          :client-secret "b4ckend")))))

(deftest test-discovery-can-advertise-backend-services ()
  (let* ((document (sesame.provider:discovery-document
                    (test-issuer)
                    :authorization-endpoint "https://issuer.example/authorize"
                    :token-endpoint "https://issuer.example/token"
                    :jwks-uri "https://issuer.example/jwks"
                    :grant-types '("authorization_code" "refresh_token"
                                   "client_credentials")
                    :auth-methods '("client_secret_basic" "private_key_jwt")))
         (parsed (sesame:parse-json (sesame:json-octets document))))
    (is (equalp #("authorization_code" "refresh_token" "client_credentials")
                (gethash "grant_types_supported" parsed)))
    (is (equalp #("client_secret_basic" "private_key_jwt")
                (gethash "token_endpoint_auth_methods_supported" parsed)))
    (is (equalp #("RS256")
                (gethash "token_endpoint_auth_signing_alg_values_supported"
                         parsed)))))
