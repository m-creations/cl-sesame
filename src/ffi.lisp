;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(defparameter +sesame-ok+ 0)

(defparameter +sesame-small-buffer+ -2)

(defparameter +sesame-verify-failed+ -7)

(defparameter *status-explanations*
  '((-1 . "the cryptographic library reported a failure")
    (-2 . "the supplied buffer was too small")
    (-3 . "the key could not be parsed")
    (-4 . "the key is not an RSA key")
    (-5 . "the RSA key is smaller than the 2048-bit minimum")
    (-6 . "an argument was missing or nonsensical")
    (-7 . "the signature did not verify")))

(define-condition sesame-error (error)
  ((status :initarg :status :reader sesame-error-status)
   (operation :initarg :operation :reader sesame-error-operation))
  (:report (lambda (condition stream)
             (format stream "~a failed: ~a"
                     (sesame-error-operation condition)
                     (or (cdr (assoc (sesame-error-status condition)
                                     *status-explanations*))
                         (format nil "unknown status ~a"
                                 (sesame-error-status condition)))))))

(defun check (status operation)
  (unless (eql status +sesame-ok+)
    (error 'sesame-error :status status :operation operation))
  status)

(cffi:defcfun ("sesame_rsa_generate" %rsa-generate) :int
  (bits :int)
  (priv-pem :pointer) (priv-cap :size) (priv-len :pointer)
  (pub-pem :pointer) (pub-cap :size) (pub-len :pointer))

(cffi:defcfun ("sesame_rsa_public_from_private" %rsa-public-from-private) :int
  (priv-pem :pointer) (priv-pem-len :size)
  (pub-pem :pointer) (pub-cap :size) (pub-len :pointer))

(cffi:defcfun ("sesame_rsa_public_from_params" %rsa-public-from-params) :int
  (n :pointer) (n-len :size)
  (e :pointer) (e-len :size)
  (pub-pem :pointer) (pub-cap :size) (pub-len :pointer))

(cffi:defcfun ("sesame_rs256_sign" %rs256-sign) :int
  (priv-pem :pointer) (priv-pem-len :size)
  (msg :pointer) (msg-len :size)
  (sig :pointer) (sig-cap :size) (sig-len :pointer))

(cffi:defcfun ("sesame_rs256_verify" %rs256-verify) :int
  (pub-pem :pointer) (pub-pem-len :size)
  (msg :pointer) (msg-len :size)
  (sig :pointer) (sig-len :size))

(cffi:defcfun ("sesame_rsa_public_params" %rsa-public-params) :int
  (pub-pem :pointer) (pub-pem-len :size)
  (n :pointer) (n-cap :size) (n-len :pointer)
  (e :pointer) (e-cap :size) (e-len :pointer))

(cffi:defcfun ("sesame_pbkdf2_sha256" %pbkdf2-sha256) :int
  (password :pointer) (password-len :size)
  (salt :pointer) (salt-len :size)
  (iterations :uint32)
  (out :pointer) (out-len :size))

(cffi:defcfun ("sesame_secure_compare" %secure-compare) :int
  (a :pointer) (a-len :size)
  (b :pointer) (b-len :size))

(cffi:defcfun ("sesame_random_bytes" %random-bytes) :int
  (out :pointer) (len :size))

(cffi:defcfun ("sesame_sha256" %sha256) :int
  (data :pointer) (len :size) (out :pointer))

(defun octets (thing)
  (etypecase thing
    (null (make-array 0 :element-type '(unsigned-byte 8)))
    (string (babel-encode thing))
    ((array (unsigned-byte 8) (*)) thing)
    (vector (coerce thing '(simple-array (unsigned-byte 8) (*))))))

(defun babel-encode (string)
  (cffi:with-foreign-string ((pointer length) string
                             :encoding :utf-8 :null-terminated-p nil)
    (foreign->octets pointer length)))

(defun foreign->octets (pointer length)
  (let ((result (make-array length :element-type '(unsigned-byte 8))))
    (dotimes (i length result)
      (setf (aref result i) (cffi:mem-aref pointer :uint8 i)))))

(defun octets->foreign (octets pointer)
  (dotimes (i (length octets) pointer)
    (setf (cffi:mem-aref pointer :uint8 i) (aref octets i))))

(defmacro with-octets-in ((pointer length octets) &body body)
  (let ((vector (gensym "OCTETS")))
    `(let* ((,vector (octets ,octets))
            (,length (length ,vector)))
       (cffi:with-foreign-pointer (,pointer (max 1 ,length))
         (octets->foreign ,vector ,pointer)
         ,@body))))
