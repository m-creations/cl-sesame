;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(defparameter +default-rsa-bits+ 2048)

(defparameter +pem-buffer-size+ 16384)

(defparameter +signature-buffer-size+ 1024)

(defun call-for-output (initial-capacity operation function)
  (let ((capacity initial-capacity)
        (grown nil))
    (loop
      (let (status needed result)
        (cffi:with-foreign-pointer (buffer capacity)
          (cffi:with-foreign-object (length-pointer :size)
            (setf (cffi:mem-ref length-pointer :size) 0)
            (setf status (funcall function buffer capacity length-pointer)
                  needed (cffi:mem-ref length-pointer :size))
            (when (eql status +sesame-ok+)
              (setf result (foreign->octets buffer needed)))))
        (cond ((eql status +sesame-ok+)
               (return result))
              ;; exactly one retry: the shim reported the size it needs
              ((and (eql status +sesame-small-buffer+) (not grown))
               (setf capacity needed
                     grown t))
              (t
               (check status operation)))))))

(defun octets->string (octets)
  (map 'string #'code-char octets))

(defun generate-rsa-key (&key (bits +default-rsa-bits+))
  (cffi:with-foreign-pointer (private +pem-buffer-size+)
    (cffi:with-foreign-pointer (public +pem-buffer-size+)
      (cffi:with-foreign-objects ((private-length :size)
                                  (public-length :size))
        (check (%rsa-generate bits
                              private +pem-buffer-size+ private-length
                              public +pem-buffer-size+ public-length)
               "generating an RSA key")
        (values (octets->string
                 (foreign->octets private (cffi:mem-ref private-length :size)))
                (octets->string
                 (foreign->octets public (cffi:mem-ref public-length :size))))))))

(defun public-key (private-pem)
  (with-octets-in (key key-length private-pem)
    (octets->string
     (call-for-output
      +pem-buffer-size+ "deriving a public key"
      (lambda (buffer capacity length)
        (%rsa-public-from-private key key-length buffer capacity length))))))

(defun rsa-public-parameters (public-pem)
  (with-octets-in (key key-length public-pem)
    (let ((capacity 2048))
      (cffi:with-foreign-pointer (modulus capacity)
        (cffi:with-foreign-pointer (exponent capacity)
          (cffi:with-foreign-objects ((modulus-length :size)
                                      (exponent-length :size))
            (check (%rsa-public-params key key-length
                                       modulus capacity modulus-length
                                       exponent capacity exponent-length)
                   "reading RSA public parameters")
            (values (foreign->octets modulus
                                     (cffi:mem-ref modulus-length :size))
                    (foreign->octets exponent
                                     (cffi:mem-ref exponent-length :size)))))))))

(defun rsa-public-key (modulus exponent)
  (with-octets-in (n n-length modulus)
    (with-octets-in (e e-length exponent)
      (octets->string
       (call-for-output
        +pem-buffer-size+ "building a public key"
        (lambda (buffer capacity length)
          (%rsa-public-from-params n n-length e e-length
                                   buffer capacity length)))))))

(defun jwk-public-key (n e)
  (let ((modulus (base64url-decode n))
        (exponent (base64url-decode e)))
    (unless (and modulus exponent)
      (error 'sesame-error :status -3 :operation "decoding a JSON Web Key"))
    (rsa-public-key modulus exponent)))

(defun sign-rs256 (private-pem message)
  (with-octets-in (key key-length private-pem)
    (with-octets-in (body body-length message)
      (call-for-output
       +signature-buffer-size+ "signing"
       (lambda (buffer capacity length)
         (%rs256-sign key key-length body body-length
                      buffer capacity length))))))

(defun verify-rs256 (public-pem message signature)
  (with-octets-in (key key-length public-pem)
    (with-octets-in (body body-length message)
      (with-octets-in (sig sig-length signature)
        (let ((status (%rs256-verify key key-length
                                     body body-length
                                     sig sig-length)))
          (cond ((eql status +sesame-ok+) t)
                ((eql status +sesame-verify-failed+) nil)
                (t (check status "verifying a signature") nil)))))))

(defun random-octets (count)
  (cffi:with-foreign-pointer (buffer (max 1 count))
    (check (%random-bytes buffer count) "generating random bytes")
    (foreign->octets buffer count)))

(defparameter +sha256-length+ 32)

(defun sha256 (message)
  (with-octets-in (body body-length message)
    (cffi:with-foreign-pointer (out +sha256-length+)
      (check (%sha256 body body-length out) "hashing")
      (foreign->octets out +sha256-length+))))

(defun random-token (&optional (octets 32))
  (base64url-encode (random-octets octets)))

(defparameter +pbkdf2-iterations+ 600000)

(defparameter +pbkdf2-salt-length+ 16)

(defparameter +pbkdf2-key-length+ 32)

(defun derive-key (password salt iterations length)
  (with-octets-in (secret secret-length password)
    (with-octets-in (salt-pointer salt-length salt)
      (cffi:with-foreign-pointer (out length)
        (check (%pbkdf2-sha256 secret secret-length
                               salt-pointer salt-length
                               iterations out length)
               "deriving a key")
        (foreign->octets out length)))))

(defun secure-equal-p (a b)
  (with-octets-in (left left-length a)
    (with-octets-in (right right-length b)
      (let ((status (%secure-compare left left-length right right-length)))
        (cond ((eql status +sesame-ok+) t)
              ((eql status +sesame-verify-failed+) nil)
              (t (check status "comparing") nil))))))

(defun hash-password (password &key (iterations +pbkdf2-iterations+))
  (let* ((salt (random-octets +pbkdf2-salt-length+))
         (hash (derive-key password salt iterations +pbkdf2-key-length+)))
    (format nil "pbkdf2-sha256$~d$~a$~a"
            iterations
            (base64url-encode salt)
            (base64url-encode hash))))

(defun split-on (character string)
  (loop with start = 0
        for position = (position character string :start start)
        collect (subseq string start position)
        while position
        do (setf start (1+ position))))

(defun verify-password (password stored)
  (let ((fields (split-on #\$ stored)))
    (and (= 4 (length fields))
         (string= "pbkdf2-sha256" (first fields))
         (let ((iterations (parse-integer (second fields) :junk-allowed t))
               (salt (base64url-decode (third fields)))
               (expected (base64url-decode (fourth fields))))
           (and iterations (plusp iterations) salt expected
                (secure-equal-p
                 (derive-key password salt iterations (length expected))
                 expected))))))
