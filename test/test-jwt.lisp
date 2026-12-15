;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(in-suite sesame-tests)

(defparameter +test-now+ 1800000000)

(defun claims (&rest overrides)
  (append overrides
          (remove-if (lambda (pair)
                       (assoc (car pair) overrides :test #'string=))
                     (list (cons "iss" "https://issuer.example")
                           (cons "aud" "https://api.example")
                           (cons "sub" "user-1")
                           (cons "exp" (+ +test-now+ 3600))
                           (cons "iat" +test-now+)))))

(defmacro with-test-clock (&body body)
  `(let ((sesame:*clock* (constantly +test-now+)))
     ,@body))

(defun token (&rest overrides)
  (sesame:encode-jwt (apply #'claims overrides) (private-key)))

(defun forge (header payload &optional (signature ""))
  (format nil "~a.~a.~a"
          (sesame:base64url-encode (sesame:json-octets header))
          (sesame:base64url-encode (sesame:json-octets payload))
          signature))

(defun verify (token &rest arguments)
  (with-test-clock
    (apply #'sesame:verify-jwt token (public-key) arguments)))

(defun rejection (token &rest arguments)
  (multiple-value-bind (claims reason) (apply #'verify token arguments)
    (if claims nil (or reason :accepted-without-reason))))

(deftest test-jwt-round-trip ()
  (with-test-clock
    (let* ((token (token))
           (claims (sesame:verify-jwt token (public-key))))
      (is (hash-table-p claims))
      (is (string= "user-1" (gethash "sub" claims)))
      (is (string= "https://issuer.example" (gethash "iss" claims))))))

(deftest test-jwt-has-three-segments-and-an-rs256-header ()
  (let* ((token (token))
         (header (sesame:decode-jwt token)))
    (is (= 2 (count #\. token)))
    (is (string= "RS256" (gethash "alg" header)))
    (is (string= "JWT" (gethash "typ" header)))))

(deftest test-jwt-kid-is-published-when-given ()
  (let ((token (sesame:encode-jwt (claims) (private-key) :kid "key-1")))
    (is (string= "key-1" (sesame:jwt-kid token)))
    (is (string= "key-1" (gethash "kid" (sesame:decode-jwt token))))))

(deftest test-jwt-checks-issuer-and-audience-when-asked ()
  (is (verify (token) :issuer "https://issuer.example"
                      :audience "https://api.example"))
  (is (eq :wrong-issuer
          (rejection (token) :issuer "https://other.example")))
  (is (eq :wrong-audience
          (rejection (token) :audience "https://other.example"))))

(deftest test-jwt-audience-may-be-an-array ()
  (let ((token (token (cons "aud" #("https://api.example"
                                    "https://other.example")))))
    (is (verify token :audience "https://api.example"))
    (is (verify token :audience "https://other.example"))
    (is (eq :wrong-audience (rejection token :audience "https://third.example")))))

(deftest test-jwt-rejects-alg-none ()
  (is (eq :unsupported-algorithm
          (rejection (forge '(("alg" . "none") ("typ" . "JWT")) (claims)))))
  ;; also with a signature present
  (is (eq :unsupported-algorithm
          (rejection (forge '(("alg" . "none") ("typ" . "JWT"))
                            (claims) "ZmFrZQ")))))

(deftest test-jwt-rejects-algorithm-confusion ()
  (dolist (algorithm '("HS256" "HS384" "HS512" "RS384" "RS512"
                       "PS256" "ES256" "NONE" "None" ""))
    (is (eq :unsupported-algorithm
            (rejection (forge (list (cons "alg" algorithm)) (claims)
                              "c2lnbmF0dXJl")))
        "expected ~a to be refused" algorithm)))

(deftest test-jwt-rejects-key-location-headers ()
  (dolist (header '("jku" "x5u" "jwk" "x5c"))
    (let ((token (forge (list (cons "alg" "RS256")
                              (cons header "https://attacker.example/keys"))
                        (claims)
                        "c2lnbmF0dXJl")))
      (is (eq :key-location-header (rejection token))
          "expected ~a to be refused" header))))

(deftest test-jwt-rejects-a-tampered-payload ()
  (let* ((token (token))
         (segments (sesame::split-token token))
         (tampered (format nil "~a.~a.~a"
                           (first segments)
                           (sesame:base64url-encode
                            (sesame:json-octets (claims (cons "sub" "admin"))))
                           (third segments))))
    (is (eq :bad-signature (rejection tampered)))))

(deftest test-jwt-rejects-a-signature-from-another-key ()
  (multiple-value-bind (other-private other-public) (sesame:generate-rsa-key)
    (declare (ignore other-public))
    (with-test-clock
      (let ((token (sesame:encode-jwt (claims) other-private)))
        (is (eq :bad-signature (rejection token)))))))

(deftest test-jwt-rejects-malformed-tokens ()
  (dolist (token '("" "." ".." "a.b" "a.b.c.d" "not-a-token"
                   "!!!.!!!.!!!" "eyJhbGciOiJSUzI1NiJ9"))
    (is (eq :malformed (rejection token))
        "expected ~s to be rejected as malformed" token))
  ;; Valid base64url that is not JSON, and JSON that is not an object.
  (is (eq :malformed (rejection (format nil "~a.~a.x"
                                        (sesame:base64url-encode "nonsense")
                                        (sesame:base64url-encode "nonsense")))))
  (is (eq :malformed (rejection (forge '(("alg" . "RS256")) #(1 2 3) "x")))))

(deftest test-jwt-rejects-an-expired-token ()
  (is (eq :expired (rejection (token (cons "exp" (- +test-now+ 3600))))))
  ;; Just outside the skew window either way.
  (is (eq :expired (rejection (token (cons "exp" (- +test-now+ 61))))))
  (is (verify (token (cons "exp" (- +test-now+ 59))))))

(deftest test-jwt-requires-an-expiry ()
  (with-test-clock
    (let ((token (sesame:encode-jwt '(("sub" . "user-1")) (private-key))))
      ;; Correctly signed, and still refused.
      (is (eq :no-expiry (rejection token)))))
  ;; A non-integer expiry is not an expiry either.
  (is (eq :no-expiry (rejection (token (cons "exp" "soon"))))))

(deftest test-jwt-honours-not-before ()
  (is (verify (token (cons "nbf" (- +test-now+ 10)))))
  (is (eq :not-yet-valid (rejection (token (cons "nbf" (+ +test-now+ 3600))))))
  ;; Within the skew allowance.
  (is (verify (token (cons "nbf" (+ +test-now+ 30)))))
  (is (eq :not-yet-valid (rejection (token (cons "nbf" "later"))))))

(deftest test-jwt-skew-is-adjustable ()
  (let ((token (token (cons "exp" (- +test-now+ 120)))))
    (is (eq :expired (rejection token)))
    (is (verify token :skew 300))))

(deftest test-public-jwk ()
  (let ((jwk (sesame:public-jwk (public-key) :kid "key-1")))
    (is (string= "RSA" (cdr (assoc "kty" jwk :test #'string=))))
    (is (string= "RS256" (cdr (assoc "alg" jwk :test #'string=))))
    (is (string= "sig" (cdr (assoc "use" jwk :test #'string=))))
    (is (string= "key-1" (cdr (assoc "kid" jwk :test #'string=))))
    (is (string= "AQAB" (cdr (assoc "e" jwk :test #'string=))))
    (is (= 256 (length (sesame:base64url-decode
                        (cdr (assoc "n" jwk :test #'string=))))))))

(deftest test-jwks-document ()
  (multiple-value-bind (other-private other-public) (sesame:generate-rsa-key)
    (declare (ignore other-private))
    (let* ((document (sesame:jwks (list (cons "key-1" (public-key))
                                        (cons "key-2" other-public))))
           (parsed (sesame:parse-json (sesame:json-octets document)))
           (keys (gethash "keys" parsed)))
      (is (vectorp keys))
      (is (= 2 (length keys)))
      (is (string= "key-1" (gethash "kid" (aref keys 0))))
      (is (string= "key-2" (gethash "kid" (aref keys 1))))
      (is (string= "RSA" (gethash "kty" (aref keys 0)))))
    ;; A bare PEM works too, and yields a key without a kid.
    (let* ((parsed (sesame:parse-json
                    (sesame:json-octets (sesame:jwks (list (public-key))))))
           (keys (gethash "keys" parsed)))
      (is (= 1 (length keys)))
      (is (null (gethash "kid" (aref keys 0)))))))
