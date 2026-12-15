;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame)

(cffi:define-foreign-library libsesame
  (:unix (:or #.(namestring
                 (asdf:system-relative-pathname
                  :cl-sesame "libsesame/build/libsesame.so"))
              (:default "libsesame")))
  (t (:default "libsesame")))

(cffi:use-foreign-library libsesame)
