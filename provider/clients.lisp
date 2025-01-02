;;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defstruct (client (:constructor make-client
                       (id &key redirect-uris scopes
                                confidential-p secret-hash)))
  (id nil :type string :read-only t)
  (redirect-uris nil :type list :read-only t)
  (scopes nil :type list :read-only t)
  (confidential-p nil :type boolean :read-only t)
  (secret-hash nil :read-only t))

(defun find-client (id clients)
  (find id clients :key #'client-id :test #'string=))

(defun matching-redirect-uri (client uri)
  (when (and uri (find uri (client-redirect-uris client) :test #'string=))
    uri))

(defun authenticate-client (client secret)
  (cond ((not (client-confidential-p client)) t)
        ((null (client-secret-hash client)) nil)
        ((null secret) nil)
        (t (cl-sesame:verify-password secret (client-secret-hash client)))))

(defun granted-scope (client requested)
  (let ((requested (if (listp requested) requested (split-scope requested))))
    (remove-if-not (lambda (scope)
                     (member scope (client-scopes client) :test #'string=))
                   requested)))

(defun split-scope (scope)
  (when scope
    (let ((result '())
          (start 0))
      (loop for position = (position #\Space scope :start start)
            do (let ((piece (subseq scope start position)))
                 (when (plusp (length piece))
                   (push piece result)))
               (unless position (return))
               (setf start (1+ position)))
      (nreverse result))))

(defun join-scope (scopes)
  (format nil "~{~a~^ ~}" scopes))
