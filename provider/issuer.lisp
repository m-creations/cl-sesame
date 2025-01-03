;;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/provider)

(defstruct (issuer (:conc-name issuer-))
  (name nil :type string :read-only t)          ; the "iss" claim
  (signing-key nil :type string :read-only t)   ; private key, PEM
  (kid nil :read-only t)
  (access-token-lifetime 3600 :read-only t)
  (id-token-lifetime 3600 :read-only t)
  ;; lifetime of an authorisation code
  (code-lifetime 60 :read-only t)
  (refresh-token-lifetime (* 60 60 24 14) :read-only t))
