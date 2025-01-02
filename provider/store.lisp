;;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defun make-lock (&optional (name "cl-sesame store"))
  (sb-thread:make-mutex :name name))

(defmacro with-lock ((lock) &body body)
  `(sb-thread:with-recursive-lock (,lock) ,@body))

(defclass store () ())

(defgeneric store-code (store code record))

(defgeneric redeem-code (store code))

(defgeneric store-refresh (store token record))

(defgeneric redeem-refresh (store token))

(defgeneric revoke-family (store family))

(defclass memory-store (store)
  ((codes :initform (make-hash-table :test #'equal) :reader store-codes)
   (refreshes :initform (make-hash-table :test #'equal) :reader store-refreshes)
   (lock :initform (make-lock) :reader store-lock)))

(defun make-memory-store ()
  (make-instance 'memory-store))

(defmethod store-code ((store memory-store) code record)
  (with-lock ((store-lock store))
    (setf (gethash code (store-codes store)) record)))

(defmethod redeem-code ((store memory-store) code)
  ;; lookup and removal are one critical section
  (with-lock ((store-lock store))
    (let ((record (gethash code (store-codes store))))
      (when record
        (remhash code (store-codes store))
        record))))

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

(defun sweep-refreshes (store)
  (let ((cutoff (- (now) *retention*))
        (doomed '()))
    (maphash (lambda (token record)
               (let ((issued (getf record :issued-at)))
                 (when (and issued (< issued cutoff))
                   (push token doomed))))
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
