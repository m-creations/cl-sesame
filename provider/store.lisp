;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defun make-lock (&optional (name "cl-sesame store"))
  (sb-thread:make-mutex :name name))

(defmacro with-lock ((lock) &body body)
  `(sb-thread:with-recursive-lock (,lock) ,@body))

(defclass store () ())

(defgeneric store-code (store code record))

(defgeneric redeem-code (store code))

(defgeneric consume-jti (store jti expiry))

(defgeneric store-refresh (store token record))

(defgeneric redeem-refresh (store token))

(defgeneric revoke-family (store family))

(defclass memory-store (store)
  ((codes :initform (make-hash-table :test #'equal) :reader store-codes)
   (refreshes :initform (make-hash-table :test #'equal) :reader store-refreshes)
   (jtis :initform (make-hash-table :test #'equal) :reader store-jtis)
   (lock :initform (make-lock) :reader store-lock)))

(defun make-memory-store ()
  (make-instance 'memory-store))

(defmethod store-code ((store memory-store) code record)
  (with-lock ((store-lock store))
    (sweep-codes store)
    (setf (gethash code (store-codes store)) record)))

(defmethod redeem-code ((store memory-store) code)
  ;; lookup and marking are one critical section
  (with-lock ((store-lock store))
    (let ((record (gethash code (store-codes store))))
      (cond ((null record) (values nil nil))
            ((getf record :spent) (values nil record))
            (t
             ;; marked, not removed: a replay must find the family to revoke
             (setf (gethash code (store-codes store))
                   (list* :spent t record))
             (values record nil))))))

(defmethod store-refresh ((store memory-store) token record)
  (with-lock ((store-lock store))
    (sweep-refreshes store)
    (setf (gethash token (store-refreshes store)) record)))

(defmethod redeem-refresh ((store memory-store) token)
  (with-lock ((store-lock store))
    (let ((record (gethash token (store-refreshes store))))
      (cond ((null record) (values nil nil))
            ((getf record :spent) (values nil record))
            (t
             ;; marked, not removed: a replay must find the family to revoke
             (setf (gethash token (store-refreshes store))
                   (list* :spent t record))
             (values record nil))))))

(defparameter *retention* (* 60 60 24 30))

(defun forgettable-p (record)
  (let ((cutoff (- (now) *retention*))
        (expires (getf record :expires-at))
        (issued (getf record :issued-at)))
    (cond (expires (< expires cutoff))
          (issued (< issued cutoff))
          (t nil))))

(defun sweep-refreshes (store)
  (let ((doomed '()))
    (maphash (lambda (token record)
               (when (forgettable-p record) (push token doomed)))
             (store-refreshes store))
    (dolist (token doomed)
      (remhash token (store-refreshes store)))))

(defmethod revoke-family ((store memory-store) family)
  (with-lock ((store-lock store))
    (let ((doomed '()))
      (maphash (lambda (token record)
                 (when (equal family (getf record :family))
                   (push token doomed)))
               (store-refreshes store))
      (dolist (token doomed (length doomed))
        (remhash token (store-refreshes store))))))

(defun sweep-codes (store)
  (let ((doomed '()))
    (maphash (lambda (code record)
               (when (forgettable-p record) (push code doomed)))
             (store-codes store))
    (dolist (code doomed)
      (remhash code (store-codes store)))))

(defmethod consume-jti ((store memory-store) jti expiry)
  (with-lock ((store-lock store))
    (let ((now (now))
          (doomed '()))
      ;; an identifier is forgotten when its assertion expires
      (maphash (lambda (key until)
                 (when (< until now) (push key doomed)))
               (store-jtis store))
      (dolist (key doomed) (remhash key (store-jtis store)))
      (unless (gethash jti (store-jtis store))
        (setf (gethash jti (store-jtis store))
              (if (integerp expiry) expiry (+ now 300)))
        t))))
