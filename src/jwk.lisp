;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(defun public-jwk (public-pem &key kid (use "sig"))
  (multiple-value-bind (modulus exponent) (rsa-public-parameters public-pem)
    (append (list (cons "kty" "RSA")
                  (cons "use" use)
                  (cons "alg" +jwt-algorithm+))
            (when kid (list (cons "kid" kid)))
            (list (cons "n" (base64url-encode modulus))
                  (cons "e" (base64url-encode exponent))))))

(defun jwks (keys)
  (list (cons "keys"
              (mapcar (lambda (key)
                        (if (consp key)
                            (public-jwk (cdr key) :kid (car key))
                            (public-jwk key)))
                      keys))))
