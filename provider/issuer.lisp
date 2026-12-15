;;; SPDX-FileCopyrightText: © 2025 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defstruct (issuer (:conc-name issuer-))
  (name nil :type string :read-only t)          ; the "iss" claim
  (signing-key nil :type string :read-only t)   ; private key, PEM
  (kid nil :read-only t)
  ;; the "aud" of an access token: the resource server; NIL means the issuer
  (audience nil :read-only t)
  ;; where clients present their credentials
  (token-endpoint nil :read-only t)
  ;; the public half of SIGNING-KEY; derived when absent
  (public-key nil :read-only t)
  ;; retired keys that verifiers must still accept, as (kid . public-pem) pairs
  (retired-keys nil :type list :read-only t)
  (access-token-lifetime 3600 :read-only t)
  (id-token-lifetime 3600 :read-only t)
  ;; lifetime of an authorisation code
  (code-lifetime 60 :read-only t)
  (refresh-token-lifetime (* 60 60 24 14) :read-only t)
  ;; how far in the future a client assertion's "exp" may be
  (max-assertion-lifetime 300 :read-only t))

(defun issuer-access-audience (issuer)
  (or (issuer-audience issuer) (issuer-name issuer)))

(defun issuer-audiences (issuer)
  (remove nil (list (issuer-name issuer) (issuer-token-endpoint issuer))))

(defun issuer-active-key (issuer)
  (cons (issuer-kid issuer)
        (or (issuer-public-key issuer)
            (cl-sesame:public-key (issuer-signing-key issuer)))))

(defun issuer-key-set (issuer)
  (cons (issuer-active-key issuer) (issuer-retired-keys issuer)))

(defun issuer-jwks (issuer)
  (cl-sesame:jwks (issuer-key-set issuer)))

(defun issuer-verification-key (issuer kid)
  (if kid
      (cdr (assoc kid (issuer-key-set issuer) :test #'equal))
      (cdr (issuer-active-key issuer))))
