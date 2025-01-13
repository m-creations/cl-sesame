;;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defparameter +interactive-grant-types+
  '("authorization_code" "refresh_token"))

(defstruct (client (:constructor make-client
                       (id &key redirect-uris scopes
                                confidential-p secret-hash keys
                                (grant-types +interactive-grant-types+)
                                (require-pkce t))))
  (id nil :type string :read-only t)
  (redirect-uris nil :type list :read-only t)
  (scopes nil :type list :read-only t)
  (confidential-p nil :type boolean :read-only t)
  (secret-hash nil :read-only t)
  ;; public keys of the client's assertions: PEM strings or (kid . pem) pairs
  (keys nil :type list :read-only t)
  (grant-types +interactive-grant-types+ :type list :read-only t)
  ;; whether this client must use PKCE; true by default
  (require-pkce t :read-only t))

(defun find-client (id clients)
  (find id clients :key #'client-id :test #'string=))

(defun matching-redirect-uri (client uri)
  (when (and uri (find uri (client-redirect-uris client) :test #'string=))
    uri))

(defparameter +jwt-bearer-assertion-type+
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")

(defun authenticate-client (client &key secret assertion assertion-type
                                        audiences store)
  (cond ((not (client-confidential-p client)) t)
        ((client-keys client)
         (and assertion
              (equal assertion-type +jwt-bearer-assertion-type+)
              (verify-client-assertion client assertion
                                       :audiences audiences
                                       :store store)))
        ((null (client-secret-hash client)) nil)
        ((null secret) nil)
        (t (cl-sesame:verify-password secret (client-secret-hash client)))))

(defun verify-client-assertion (client assertion &key audiences store)
  (let ((key (assertion-key client assertion)))
    (when key
      (multiple-value-bind (claims reason)
          (cl-sesame:verify-jwt assertion key :issuer (client-id client))
        (declare (ignore reason))
        (and claims
             ;; iss and sub are both the client (RFC 7523)
             (equal (gethash "sub" claims) (client-id client))
             (assertion-audience-p (gethash "aud" claims) audiences)
             (let ((jti (gethash "jti" claims)))
               (and (stringp jti)
                    store
                    (consume-jti store jti (gethash "exp" claims))))
             t)))))

(defun assertion-audience-p (claim audiences)
  (let ((present (etypecase claim
                   (string (list claim))
                   (vector (coerce claim 'list))
                   (t nil))))
    (and present
         (some (lambda (value)
                 (member value audiences :test #'equal))
               present)
         t)))

(defun assertion-key (client assertion)
  (let* ((kid (ignore-errors (cl-sesame:jwt-kid assertion)))
         (keys (client-keys client)))
    (cond (kid (let ((entry (find-if (lambda (key)
                                       (and (consp key)
                                            (equal (car key) kid)))
                                     keys)))
                 (and entry (cdr entry))))
          ((rest keys) nil)
          ((consp (first keys)) (cdr (first keys)))
          (t (first keys)))))

(defun client-grant-type-p (client grant-type)
  (and (member grant-type (client-grant-types client) :test #'string=) t))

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
