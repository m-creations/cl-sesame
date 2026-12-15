;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(defparameter +base64url-alphabet+
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

(defparameter +base64url-values+
  (let ((table (make-array 128 :element-type 'fixnum :initial-element -1)))
    (loop for char across +base64url-alphabet+
          for index from 0
          do (setf (aref table (char-code char)) index))
    table))

(defun base64url-encode (octets)
  (let* ((octets (octets octets))
         (length (length octets))
         (result (make-string (ceiling (* length 8) 6)))
         (position 0)
         (accumulator 0)
         (bits 0))
    (loop for octet across octets
          do (setf accumulator (logior (ash accumulator 8) octet))
             (incf bits 8)
             (loop while (>= bits 6)
                   do (decf bits 6)
                      (setf (char result position)
                            (char +base64url-alphabet+
                                  (ldb (byte 6 bits) accumulator))
                            position (1+ position))))
    ;; A trailing 2 or 4 bits becomes one more character, left-aligned.
    (when (plusp bits)
      (setf (char result position)
            (char +base64url-alphabet+
                  (ldb (byte 6 0) (ash accumulator (- 6 bits))))
            position (1+ position)))
    (subseq result 0 position)))

(defun base64url-decode (string)
  (let* ((length (length string))
         (result (make-array (floor (* length 6) 8)
                             :element-type '(unsigned-byte 8)
                             :fill-pointer 0))
         (accumulator 0)
         (bits 0))
    (loop for char across string
          for code = (char-code char)
          for value = (if (< code 128) (aref +base64url-values+ code) -1)
          do (when (minusp value)
               (return-from base64url-decode nil))
             (setf accumulator (logior (ash accumulator 6) value))
             (incf bits 6)
             (when (>= bits 8)
               (decf bits 8)
               (vector-push (ldb (byte 8 bits) accumulator) result)))
    ;; the leftover bits must be zero
    (unless (zerop (ldb (byte bits 0) accumulator))
      (return-from base64url-decode nil))
    (coerce result '(simple-array (unsigned-byte 8) (*)))))
