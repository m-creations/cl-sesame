;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(defsuite* (sesame-tests))

(defun run-tests ()
  (let ((result (without-debugging (sesame-tests))))
    (format t "~&~a~%" result)
    (unless (zerop (length (hu.dwim.stefil::failure-descriptions-of result)))
      (error "cl-sesame test suite failed: ~a" result))
    result))
