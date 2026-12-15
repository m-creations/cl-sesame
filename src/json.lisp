;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(define-condition json-write-error (error)
  ((value :initarg :value :reader json-write-error-value))
  (:report (lambda (condition stream)
             (format stream "cannot represent ~s as JSON"
                     (json-write-error-value condition)))))

(defun write-json-string (string stream)
  (write-char #\" stream)
  (loop for char across string
        for code = (char-code char)
        do (cond ((char= char #\") (write-string "\\\"" stream))
                 ((char= char #\\) (write-string "\\\\" stream))
                 ((char= char #\Newline) (write-string "\\n" stream))
                 ((char= char #\Return) (write-string "\\r" stream))
                 ((char= char #\Tab) (write-string "\\t" stream))
                 ;; below space: \u form where there is no short escape
                 ((< code #x20) (format stream "\\u~(~4,'0x~)" code))
                 (t (write-char char stream))))
  (write-char #\" stream))

(defun alist-p (value)
  (and (consp value)
       (every (lambda (element)
                (and (consp element)
                     (let ((key (car element)))
                       (or (stringp key)
                           (and key (symbolp key))))))
              value)))

(defun write-json-pairs (pairs stream)
  (let ((seen (make-hash-table :test #'equal)))
    (loop for (key . value) in pairs
          for name = (string key)
          for first = t then nil
          do (when (gethash name seen)
               (error 'json-write-error :value name))
             (setf (gethash name seen) t)
             (unless first (write-char #\, stream))
             (write-json-string name stream)
             (write-char #\: stream)
             (write-json value stream))))

(defun write-json (value &optional (stream *standard-output*))
  (etypecase value
    ;; NIL is false and :NULL is null, as jaysimd:parse produces them
    (null (write-string "false" stream))
    ((eql t) (write-string "true" stream))
    ((eql :null) (write-string "null" stream))
    (integer (format stream "~d" value))
    (string (write-json-string value stream))
    (hash-table
     (write-char #\{ stream)
     (let ((first t))
       (maphash (lambda (key value)
                  (unless first (write-char #\, stream))
                  (setf first nil)
                  (write-json-string (string key) stream)
                  (write-char #\: stream)
                  (write-json value stream))
                value))
     (write-char #\} stream))
    (cons
     (cond ((alist-p value)
            (write-char #\{ stream)
            (write-json-pairs value stream)
            (write-char #\} stream))
           (t
            ;; a plain list is an array; plists are not accepted
            (write-char #\[ stream)
            (loop for element in value
                  for first = t then nil
                  do (unless first (write-char #\, stream))
                     (write-json element stream))
            (write-char #\] stream))))
    (vector
     (write-char #\[ stream)
     (loop for element across value
           for first = t then nil
           do (unless first (write-char #\, stream))
              (write-json element stream))
     (write-char #\] stream)))
  value)

(defun json-string (value)
  (with-output-to-string (stream)
    (write-json value stream)))

(defun json-octets (value)
  (octets (json-string value)))

(defun parse-json (octets-or-string)
  (handler-case (jaysimd:parse (octets octets-or-string))
    (error () nil)))
