;;; SPDX-FileCopyrightText: © 2024 m-creations GmbH
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(in-package #:cl-sesame/test)

(in-suite sesame-tests)

(deftest test-json-scalars ()
  (is (string= "42" (sesame:json-string 42)))
  (is (string= "-7" (sesame:json-string -7)))
  (is (string= "\"text\"" (sesame:json-string "text")))
  (is (string= "true" (sesame:json-string t)))
  (is (string= "false" (sesame:json-string nil)))
  (is (string= "null" (sesame:json-string :null))))

(deftest test-json-escaping ()
  (is (string= "\"a\\\"b\"" (sesame:json-string "a\"b")))
  (is (string= "\"a\\\\b\"" (sesame:json-string "a\\b")))
  (is (string= "\"a\\nb\"" (sesame:json-string (format nil "a~%b"))))
  ;; control characters without a short escape take the \u form
  (is (string= "\"\\u0000\"" (sesame:json-string (string (code-char 0)))))
  (is (string= "\"\\u001f\"" (sesame:json-string (string (code-char 31))))))

(deftest test-json-objects-and-arrays ()
  (is (string= "{\"a\":1,\"b\":\"x\"}"
               (sesame:json-string '(("a" . 1) ("b" . "x")))))
  (is (string= "[1,2,3]" (sesame:json-string #(1 2 3))))
  (is (string= "[]" (sesame:json-string #())))
  (is (string= "{\"a\":[1,2]}"
               (sesame:json-string '(("a" . #(1 2)))))))

(deftest test-json-distinguishes-alists-from-lists-of-alists ()
  (is (string= "[{\"a\":1},{\"a\":2}]"
               (sesame:json-string (list (list (cons "a" 1))
                                         (list (cons "a" 2))))))
  (is (string= "{\"a\":1}" (sesame:json-string (list (cons "a" 1)))))
  (is (string= "[\"a\",\"b\"]" (sesame:json-string (list "a" "b")))))

(deftest test-json-round-trip-through-jaysimd ()
  (let* ((written (sesame:json-string
                   '(("s" . "text") ("i" . 42) ("t" . t)
                     ("f" . nil) ("n" . :null) ("a" . #(1 "two")))))
         (parsed (sesame:parse-json written)))
    (is (string= "text" (gethash "s" parsed)))
    (is (eql 42 (gethash "i" parsed)))
    (is (eq t (gethash "t" parsed)))
    (is (eq nil (gethash "f" parsed)))
    (is (eq :null (gethash "n" parsed)))
    (is (equalp #(1 "two") (gethash "a" parsed)))))

(deftest test-json-round-trip-of-a-hash-table ()
  (let* ((table (make-hash-table :test #'equal)))
    (setf (gethash "k" table) "v")
    (is (string= "{\"k\":\"v\"}" (sesame:json-string table)))))

(deftest test-json-unicode-survives ()
  (let ((parsed (sesame:parse-json (sesame:json-octets '(("k" . "grüß"))))))
    (is (string= "grüß" (gethash "k" parsed)))))

(deftest test-json-refuses-what-it-cannot-represent ()
  (signals error (sesame:json-string 1.5))
  (signals error (sesame:json-string #'identity)))

(deftest test-json-refuses-duplicate-keys ()
  (signals sesame:json-write-error
    (sesame:json-string '(("a" . 1) ("b" . 2) ("a" . 3))))
  (is (string= "{\"a\":1,\"b\":2}"
               (sesame:json-string '(("a" . 1) ("b" . 2))))))

(deftest test-parse-json-rejects-malformed-input ()
  (is (null (sesame:parse-json "{")))
  (is (null (sesame:parse-json "")))
  (is (null (sesame:parse-json "{\"a\":}"))))
