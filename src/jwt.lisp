;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(defparameter +jwt-algorithm+ "RS256")

(defparameter *clock* (lambda () (- (get-universal-time)
                                    (encode-universal-time 0 0 0 1 1 1970 0))))

(defun now ()
  (funcall *clock*))

(defparameter +default-clock-skew+ 60)

(defun encode-jwt (claims private-pem &key kid (type "JWT"))
  (let* ((header (append (list (cons "alg" +jwt-algorithm+)
                               (cons "typ" type))
                         (when kid (list (cons "kid" kid)))))
         (signing-input
           (format nil "~a.~a"
                   (base64url-encode (json-octets header))
                   (base64url-encode (json-octets claims))))
         (signature (sign-rs256 private-pem signing-input)))
    (format nil "~a.~a" signing-input (base64url-encode signature))))

(defun split-token (token)
  (let ((first-dot (position #\. token)))
    (when first-dot
      (let ((second-dot (position #\. token :start (1+ first-dot))))
        (when (and second-dot
                   (null (position #\. token :start (1+ second-dot))))
          (list (subseq token 0 first-dot)
                (subseq token (1+ first-dot) second-dot)
                (subseq token (1+ second-dot))))))))

(defun decode-jwt (token)
  (let ((segments (split-token token)))
    (when segments
      (destructuring-bind (header-segment payload-segment signature-segment)
          segments
        (let ((header (parse-json (base64url-decode header-segment)))
              (payload (parse-json (base64url-decode payload-segment)))
              (signature (base64url-decode signature-segment)))
          (when (and (hash-table-p header) (hash-table-p payload) signature)
            (values header payload signature
                    (format nil "~a.~a" header-segment payload-segment))))))))

(defun jwt-kid (token)
  (let ((header (decode-jwt token)))
    (when header (gethash "kid" header))))

(defun audience-matches-p (claim expected)
  (etypecase claim
    (string (string= claim expected))
    (vector (find expected claim :test #'equal))
    (t nil)))

(defun verify-jwt (token public-pem
                   &key issuer audience
                        (skew +default-clock-skew+)
                        (time (now)))
  (multiple-value-bind (header payload signature signing-input)
      (decode-jwt token)
    (cond
      ((null header) (values nil :malformed))
      ((not (equal (gethash "alg" header) +jwt-algorithm+))
       (values nil :unsupported-algorithm))
      ((or (gethash "jku" header) (gethash "x5u" header)
           (gethash "jwk" header) (gethash "x5c" header))
       (values nil :key-location-header))
      ((not (verify-rs256 public-pem signing-input signature))
       (values nil :bad-signature))
      (t
       (let ((expiry (gethash "exp" payload))
             (not-before (gethash "nbf" payload)))
         (cond
           ((not (integerp expiry)) (values nil :no-expiry))
           ((>= time (+ expiry skew)) (values nil :expired))
           ((and not-before
                 (or (not (integerp not-before))
                     (< (+ time skew) not-before)))
            (values nil :not-yet-valid))
           ((and issuer (not (equal (gethash "iss" payload) issuer)))
            (values nil :wrong-issuer))
           ((and audience
                 (not (audience-matches-p (gethash "aud" payload) audience)))
            (values nil :wrong-audience))
           (t payload)))))))
