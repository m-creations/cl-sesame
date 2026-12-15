;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(in-suite sesame-tests)

(defvar *keys* nil)

(defun test-keys ()
  (or *keys*
      (setf *keys* (multiple-value-list (sesame:generate-rsa-key)))))

(defun private-key () (first (test-keys)))

(defun public-key () (second (test-keys)))

(defun ascii (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

(deftest test-generate-rsa-key ()
  (multiple-value-bind (private public) (sesame:generate-rsa-key)
    (is (search "-----BEGIN PRIVATE KEY-----" private))
    (is (search "-----END PRIVATE KEY-----" private))
    (is (search "-----BEGIN PUBLIC KEY-----" public))
    (is (search "-----END PUBLIC KEY-----" public))))

(deftest test-weak-keys-are-refused ()
  (signals sesame:sesame-error (sesame:generate-rsa-key :bits 1024))
  (signals sesame:sesame-error (sesame:generate-rsa-key :bits 512)))

(deftest test-public-key-derivation ()
  (is (string= (sesame:public-key (private-key)) (public-key))))

(deftest test-malformed-key-signals ()
  (signals sesame:sesame-error
    (sesame:sign-rs256 "-----BEGIN PRIVATE KEY-----
bm90IGEga2V5
-----END PRIVATE KEY-----" (ascii "x")))
  (signals sesame:sesame-error
    (sesame:verify-rs256 "not a key at all" (ascii "x") (ascii "y"))))

(deftest test-rsa-public-parameters ()
  (multiple-value-bind (modulus exponent)
      (sesame:rsa-public-parameters (public-key))
    ;; 2048 bits, with a significant leading octet
    (is (= 256 (length modulus)))
    (is (plusp (aref modulus 0)))
    ;; 65537, big-endian, minimal width.
    (is (equalp #(1 0 1) (coerce exponent 'vector)))))

(deftest test-sign-verify-round-trip ()
  (let* ((message (ascii "the message that was signed"))
         (signature (sesame:sign-rs256 (private-key) message)))
    (is (= 256 (length signature)))
    (is (sesame:verify-rs256 (public-key) message signature))))

(deftest test-sign-accepts-a-string ()
  (let ((signature (sesame:sign-rs256 (private-key) "grüß dich")))
    (is (sesame:verify-rs256 (public-key) "grüß dich" signature))
    (is (not (sesame:verify-rs256 (public-key) "gruss dich" signature)))))

(deftest test-empty-message-signs ()
  (let ((signature (sesame:sign-rs256 (private-key) "")))
    (is (sesame:verify-rs256 (public-key) "" signature))))

(deftest test-tampered-message-fails-verification ()
  (let ((signature (sesame:sign-rs256 (private-key) (ascii "amount=10"))))
    (is (not (sesame:verify-rs256 (public-key) (ascii "amount=99") signature)))))

(deftest test-tampered-signature-fails-verification ()
  (let* ((message (ascii "a message"))
         (signature (sesame:sign-rs256 (private-key) message))
         (corrupted (copy-seq signature)))
    (setf (aref corrupted 0) (logxor 1 (aref corrupted 0)))
    (is (not (sesame:verify-rs256 (public-key) message corrupted)))
    ;; Truncation is rejected too, not merely a differing byte.
    (is (not (sesame:verify-rs256 (public-key) message
                                  (subseq signature 0 255))))))

(deftest test-signature-from-another-key-fails ()
  (let* ((message (ascii "a message"))
         (signature (sesame:sign-rs256 (private-key) message)))
    (multiple-value-bind (other-private other-public)
        (sesame:generate-rsa-key)
      (declare (ignore other-private))
      (is (not (sesame:verify-rs256 other-public message signature))))))

(deftest test-empty-signature-fails-verification ()
  (is (not (sesame:verify-rs256 (public-key) (ascii "a message") #())))
  (is (not (sesame:verify-rs256 (public-key) (ascii "a message")
                                (sesame:base64url-decode "")))))

(deftest test-verification-failure-is-not-an-error ()
  (let ((message (ascii "a message")))
    (is (not (sesame:verify-rs256 (public-key) message
                                  (sesame:random-octets 256))))))

(deftest test-base64url-round-trip ()
  (dolist (input '("" "f" "fo" "foo" "foob" "fooba" "foobar"))
    (let ((octets (ascii input)))
      (is (equalp octets (sesame:base64url-decode
                          (sesame:base64url-encode octets)))))))

(deftest test-base64url-is-unpadded-and-url-safe ()
  (is (string= "Zg" (sesame:base64url-encode (ascii "f"))))
  (is (string= "Zm8" (sesame:base64url-encode (ascii "fo"))))
  (is (string= "Zm9v" (sesame:base64url-encode (ascii "foo"))))
  ;; 0xFB 0xFF encodes with '-' and '_'
  (let ((encoded (sesame:base64url-encode
                  (coerce #(251 255 190) '(vector (unsigned-byte 8))))))
    (is (not (find #\+ encoded)))
    (is (not (find #\/ encoded)))
    (is (not (find #\= encoded)))))

(deftest test-base64url-rejects-invalid-input ()
  (is (null (sesame:base64url-decode "not valid!")))
  (is (null (sesame:base64url-decode "Zm9v+")))
  (is (null (sesame:base64url-decode "Zm9v/")))
  ;; padding is rejected
  (is (null (sesame:base64url-decode "Zg=="))))

(deftest test-base64url-rejects-non-canonical-encodings ()
  (is (equalp (ascii "f") (sesame:base64url-decode "Zg")))
  (is (null (sesame:base64url-decode "Zh"))))

(deftest test-base64url-handles-all-octet-values ()
  (let ((all (coerce (loop for i below 256 collect i)
                     '(vector (unsigned-byte 8)))))
    (is (equalp all (sesame:base64url-decode
                     (sesame:base64url-encode all))))))

(deftest test-random-octets ()
  (is (= 32 (length (sesame:random-octets 32))))
  (is (= 1 (length (sesame:random-octets 1))))
  ;; the buffer is not constant
  (is (not (equalp (sesame:random-octets 32) (sesame:random-octets 32)))))

(deftest test-random-token ()
  (let ((token (sesame:random-token)))
    (is (stringp token))
    (is (= 32 (length (sesame:base64url-decode token))))
    (is (not (string= token (sesame:random-token))))))

(deftest test-pbkdf2-known-answers ()
  (is (equalp
       (coerce #(#x12 #x0f #xb6 #xcf #xfc #xf8 #xb3 #x2c
                 #x43 #xe7 #x22 #x52 #x56 #xc4 #xf8 #x37
                 #xa8 #x65 #x48 #xc9 #x2c #xcc #x35 #x48
                 #x08 #x05 #x98 #x7c #xb7 #x0b #xe1 #x7b)
               '(vector (unsigned-byte 8)))
       (sesame:derive-key "password" "salt" 1 32)))
  (is (equalp
       (coerce #(#xc5 #xe4 #x78 #xd5 #x92 #x88 #xc8 #x41
                 #xaa #x53 #x0d #xb6 #x84 #x5c #x4c #x8d
                 #x96 #x28 #x93 #xa0 #x01 #xce #x4e #x11
                 #xa4 #x96 #x38 #x73 #xaa #x98 #x13 #x4a)
               '(vector (unsigned-byte 8)))
       (sesame:derive-key "password" "salt" 4096 32))))

(deftest test-secure-equal-p ()
  (is (sesame:secure-equal-p (ascii "abc") (ascii "abc")))
  (is (not (sesame:secure-equal-p (ascii "abc") (ascii "abd"))))
  (is (not (sesame:secure-equal-p (ascii "abc") (ascii "abcd"))))
  (is (sesame:secure-equal-p (ascii "") (ascii ""))))

(deftest test-password-round-trip ()
  ;; a low iteration count: these tests are about format and comparison
  (let ((stored (sesame:hash-password "correct horse" :iterations 1000)))
    (is (sesame:verify-password "correct horse" stored))
    (is (not (sesame:verify-password "Correct horse" stored)))
    (is (not (sesame:verify-password "" stored)))))

(deftest test-password-hashes-are-salted ()
  (let ((first (sesame:hash-password "same" :iterations 1000))
        (second (sesame:hash-password "same" :iterations 1000)))
    (is (not (string= first second)))
    (is (sesame:verify-password "same" first))
    (is (sesame:verify-password "same" second))))

(deftest test-password-hash-is-self-describing ()
  (let* ((stored (sesame:hash-password "x" :iterations 1234))
         (fields (sesame::split-on #\$ stored)))
    (is (eql 0 (search "pbkdf2-sha256$1234$" stored)))
    (is (= 4 (length fields)))
    ;; rewriting the recorded count must make the hash fail
    (is (not (sesame:verify-password
              "x" (format nil "~a$999$~a$~a"
                          (first fields) (third fields) (fourth fields)))))))

(deftest test-malformed-stored-hash-fails-closed ()
  (dolist (stored '("" "garbage" "pbkdf2-sha256$1000$notbase64!$abc"
                    "pbkdf2-sha256$1000$YWJj" "bcrypt$1000$YWJj$YWJj"
                    "pbkdf2-sha256$0$YWJj$YWJj"
                    "pbkdf2-sha256$notanumber$YWJj$YWJj"))
    (is (not (sesame:verify-password "x" stored))
        "expected ~s to fail verification" stored)))

(deftest test-jwk-round-trip ()
  (multiple-value-bind (modulus exponent)
      (sesame:rsa-public-parameters (public-key))
    (let ((rebuilt (sesame:rsa-public-key modulus exponent))
          (signature (sesame:sign-rs256 (private-key) (ascii "signed"))))
      (is (string= (public-key) rebuilt))
      (is (sesame:verify-rs256 rebuilt (ascii "signed") signature))))
  ;; And through the base64url form a key set actually carries.
  (let* ((jwk (sesame:public-jwk (public-key) :kid "k"))
         (field (lambda (name) (cdr (assoc name jwk :test #'string=))))
         (rebuilt (sesame:jwk-public-key (funcall field "n")
                                         (funcall field "e"))))
    (is (string= (public-key) rebuilt))))

(deftest test-jwk-rejects-unusable-keys ()
  (signals sesame:sesame-error
    (sesame:jwk-public-key "not base64url!" "AQAB"))
  (signals sesame:sesame-error
    ;; 256-bit modulus -- well-formed and far below the minimum.
    (sesame:rsa-public-key (sesame:random-octets 32)
                           (coerce #(1 0 1) '(vector (unsigned-byte 8))))))
