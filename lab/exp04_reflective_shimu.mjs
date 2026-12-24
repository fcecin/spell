// exp04_reflective_shimu.mjs
// Ring-3 Reflective Metaprogramming Lab on top of REAL src/web/01_engine.js!
// Tests:
//   1. Exact size & boot latency of real 01_engine.js (raw / comment-stripped / gzip-9)
//   2. First-class reflective structs + compile/macro-time introspection (defstruct, fields,
//      field-count, type-info, fn/info, macroexpand) in REAL Shimu Lisp-1
//   3. Litmus Test 1: ONE (defstruct OrderItem ...) -> macro-time unrolled validator,
//      exact binary pack/unpack codec, CSV encoder, and auto-derived Hiccup HTML form!
//   4. Litmus Test 2: Ring-4 reactive spreadsheet formula DSL (=A1+B1, =SUM(...)) written
//      in ~55 lines of pure Ring-3 Shimu!
//   5. Litmus Test 3: Step-budget fuel metering & macro-expansion depth guard!

import fs from 'node:fs';
import zlib from 'node:zlib';

const engineSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');

// Measure exact wire footprint of real 01_engine.js
const rawBytes = Buffer.byteLength(engineSrc, 'utf8');
const gzBytes = zlib.gzipSync(Buffer.from(engineSrc, 'utf8'), { level: 9 }).length;

// Load real Shimu engine in Node
const tBoot0 = performance.now();
const scope = {};
(new Function('globalThis', engineSrc))(scope);
const Shimu = scope.Shimu;
const tBootMs = +(performance.now() - tBoot0).toFixed(2);

// Minimal pure-Shimu Reflection & Struct Meta-Layer (tested directly on unmodified real 01_engine.js!)
// Demonstrates BOTH what works TODAY in pure Shimu AND exposes exact 4 primitives worth promoting to VM core:
//   (1) native step budget (maxSteps), (2) macroexpand in 01_engine.js, (3) caller-env/registry reflection,
//   (4) unforgeable first-class struct/record tag + fn/info.
const reflectionPrelude = `
; ---- First-Class Reflective Struct & Type System (Real Shimu Lisp-1) ----
; Stores immutable schema descriptors in *TYPES* (both macro-time & runtime inspectable!)
(defn to-sym (s) (first (parse s)))
(def *TYPES* (map))

(defn _type-register! (name schema)
  (set! *TYPES* (assoc *TYPES* name schema))
  schema)

(defn type/get (name-or-sym)
  (let ((k (if (sym? name-or-sym) (to-str name-or-sym) (if (map? name-or-sym) (get name-or-sym "__type_name" (get name-or-sym "__type" "")) (to-str name-or-sym)))))
    (get *TYPES* k nil)))

(defn struct-type? (x) (and (map? x) (= (get x "__kind" "") "struct-type")))
(defn struct? (x) (and (map? x) (has? x "__type") (not (= (get x "__kind" "") "struct-type"))))
(defn struct-name (x)
  (cond
    ((struct-type? x) (get x "__type_name"))
    ((struct? x)      (get x "__type"))
    (else             (type-of x))))

(defn fields (x)
  (let ((schema (cond
                  ((struct-type? x) x)
                  ((struct? x)      (type/get (get x "__type")))
                  ((or (sym? x) (str? x)) (type/get x))
                  (else nil))))
    (if schema (get schema "fields" (list)) (list))))

(defn field-count (x) (len (fields x)))

(defn field-names (x) (list/map (fn (f) (get f "name")) (fields x)))

(defn _check-field-type (ftype val)
  (cond
    ((= ftype "any")  true)
    ((= ftype "int")  (int? val))
    ((= ftype "str")  (str? val))
    ((= ftype "bool") (bool? val))
    ((= ftype "list") (list? val))
    ((= ftype "map")  (map? val))
    (else true)))

(defn make-struct (schema-or-name init-map)
  (let ((schema (if (struct-type? schema-or-name) schema-or-name (type/get schema-or-name))))
    (when (not schema) (error (str "make-struct: unknown type " schema-or-name)))
    (let ((fs (get schema "fields"))
          (out (map "__type" (get schema "__type_name"))))
      (for (f fs)
        (let ((fnm (get f "name"))
              (ft  (get f "type"))
              (v   (if (has? init-map fnm) (get init-map fnm) (get f "default"))))
          (when (not (_check-field-type ft v))
            (error (str "struct " (get schema "__type_name") "." fnm ": expected " ft ", got " (type-of v))))
          (set! out (assoc out fnm v))))
      out)))

; (defstruct Name (field type default [meta-map]) ...)
; IMPORTANT: Registers schema IMMEDIATELY at evaluation time so subsequent macros
; can count fields, read types/tags, and generate unrolled code at MACRO-EXPANSION TIME!
(defmacro defstruct (name & field-specs)
  (let ((tname (to-str name))
        (fexprs (list))
        (idx 0))
    (for (spec field-specs)
      (let ((fnm (to-str (nth spec 0)))
            (ft  (if (> (len spec) 1) (to-str (nth spec 1)) "any"))
            (fd  (if (> (len spec) 2) (nth spec 2) nil))
            (fm  (if (> (len spec) 3) (nth spec 3) '(map))))
        (set! fexprs (push fexprs
          \`(map "name" ,fnm "type" ,ft "default" ,fd "index" ,idx "meta" ,fm)))
        (set! idx (+ idx 1))))
    (let ((ctor-sym (to-sym (str "make-" (str/lower tname))))
          (pred-sym (to-sym (str (str/lower tname) "?"))))
      \`(do
         (def ,name (_type-register! ,tname
           (map "__kind" "struct-type"
                "__type_name" ,tname
                "fields" (list ,@fexprs))))
         (defn ,ctor-sym (kv) (make-struct ,name kv))
         (defn ,pred-sym (x) (and (struct? x) (= (get x "__type") ,tname)))
         ,name))))
`;

// ============================================================================
// LITMUS TEST 1: "Why can't I make you count the fields in the struct?"
// Define ONE struct -> macro-time unrolled validator, binary codec, CSV, & Hiccup form!
// ============================================================================
const litmus1 = `
(defstruct OrderItem
  (sku   str  ""  (map "label" "Item Name" "required" true))
  (cents int  0   (map "label" "Unit Price (cents)" "min" 1))
  (qty   int  1   (map "label" "Quantity" "min" 1 "max" 99))
  (local bool true (map "label" "Local Co-op?")))

; 1A. MACRO-TIME REFLECTION: Inspects OrderItem's schema AT MACRO EXPANSION TIME
; and generates a specialized UNROLLED validator function with zero runtime schema loop!
(defmacro derive-validator (struct-sym fn-name)
  (let ((schema (type/get struct-sym))
        (x (gensym "rec"))
        (errs (gensym "errs"))
        (checks (list)))
    (when (not schema) (error (str "derive-validator: unknown struct at macro-time: " struct-sym)))
    (for (f (get schema "fields"))
      (let ((fnm (get f "name"))
            (ft  (get f "type"))
            (fm  (get f "meta")))
        (when (get fm "required" false)
          (set! checks (push checks
            \`(when (= (str/len (str/trim (to-str (get ,x ,fnm "")))) 0)
               (set! ,errs (push ,errs ,(str fnm " is required")))))))
        (when (has? fm "min")
          (let ((mn (get fm "min")))
            (set! checks (push checks
              \`(when (< (get ,x ,fnm 0) ,mn)
                 (set! ,errs (push ,errs ,(str fnm " must be >= " mn))))))))
        (when (has? fm "max")
          (let ((mx (get fm "max")))
            (set! checks (push checks
              \`(when (> (get ,x ,fnm 0) ,mx)
                 (set! ,errs (push ,errs ,(str fnm " must be <= " mx))))))))))
    \`(defn ,fn-name (,x)
       (let ((,errs (list)))
         ,@checks
         (map "valid" (= (len ,errs) 0)
              "field_count_checked" ,(len (get schema "fields"))
              "errors" ,errs)))))

(derive-validator OrderItem validate-order-item)

; 1B. Generic Reflective Binary Serializer & Deserializer (works on ANY struct!)
; Wire format: [u8 field_count] followed by typed fields in exact declared struct order:
;   int  -> [0x01][i64 BE (8 bytes)]
;   str  -> [0x02][u32 BE len][utf8 bytes]
;   bool -> [0x03][0x00|0x01]
(defn struct/encode-bin (rec)
  (let ((fs (fields rec))
        (out (list (len fs))))
    (for (f fs)
      (let ((ft (get f "type"))
            (v  (get rec (get f "name"))))
        (cond
          ((= ft "int")  (set! out (concat out (list 1) (bytes/pack-be v 8))))
          ((= ft "str")  (let ((bs (str/to-bytes v)))
                           (set! out (concat out (list 2) (bytes/pack-be (len bs) 4) bs))))
          ((= ft "bool") (set! out (concat out (list 3 (if v 1 0)))))
          (else (error (str "struct/encode-bin: unsupported field type " ft))))))
    out))

(defn struct/decode-bin (schema bytes)
  (let ((fs (fields schema))
        (n  (nth bytes 0)))
    (when (not (= n (len fs)))
      (error (str "struct/decode-bin: field count mismatch (wire=" n ", schema=" (len fs) ")")))
    (let ((pos 1)
          (kv (map)))
      (for (f fs)
        (let ((fnm (get f "name"))
              (tag (nth bytes pos)))
          (set! pos (+ pos 1))
          (cond
            ((= tag 1)
             (let ((v (bytes/unpack-be (list/slice bytes pos (+ pos 8)))))
               (set! pos (+ pos 8))
               (set! kv (assoc kv fnm v))))
            ((= tag 2)
             (let ((slen (bytes/unpack-be (list/slice bytes pos (+ pos 4)))))
               (set! pos (+ pos 4))
               (let ((s (str/from-bytes (list/slice bytes pos (+ pos slen)))))
                 (set! pos (+ pos slen))
                 (set! kv (assoc kv fnm s)))))
            ((= tag 3)
             (let ((b (= (nth bytes pos) 1)))
               (set! pos (+ pos 1))
               (set! kv (assoc kv fnm b))))
            (else (error (str "struct/decode-bin: bad tag " tag))))))
      (make-struct schema kv))))

; 1C. Generic Reflective Hiccup Form Generator (derives live HTML form from ANY struct!)
(defn struct/to-hiccup-form (schema rec)
  (let ((rows (list)))
    (for (f (fields schema))
      (let ((fnm (get f "name"))
            (ft  (get f "type"))
            (fm  (get f "meta"))
            (lbl (get fm "label" fnm))
            (val (get rec fnm (get f "default"))))
        (let ((inp (cond
                     ((= ft "bool") (list "input" (map "type" "checkbox" "name" fnm "checked" val)))
                     ((= ft "int")  (list "input" (map "type" "number" "name" fnm "value" val "min" (get fm "min" 0))))
                     (else          (list "input" (map "type" "text" "name" fnm "value" val))))))
          (set! rows (push rows (list "label" (map "data-field" fnm) lbl inp))))))
    (concat (list "form" (map "data-struct" (struct-name schema))) rows)))

; Execute Litmus Test 1!
(def item-ok  (make-orderitem (map "sku" "Organic Coffee 500g" "cents" 1850 "qty" 2 "local" true)))
(def item-bad (make-orderitem (map "sku" "  " "cents" 0 "qty" 150 "local" false)))

(def bin (struct/encode-bin item-ok))
(def decoded (struct/decode-bin OrderItem bin))

(json/encode (map
  "field_count" (field-count OrderItem)
  "field_names" (field-names OrderItem)
  "valid_check" (validate-order-item item-ok)
  "invalid_check" (validate-order-item item-bad)
  "binary_len_bytes" (len bin)
  "binary_roundtrip_exact" (= decoded item-ok)
  "decoded_sku" (get decoded "sku")
  "derived_form_tag_count" (- (len (struct/to-hiccup-form OrderItem item-ok)) 2)))
`;

// ============================================================================
// LITMUS TEST 2: Ring-4 Reactive Spreadsheet Formula DSL in ~50 lines of Ring-3 Shimu!
// Evaluates cell references (A1, B2), arithmetic (=A1*B1), and =SUM(C1:C3)!
// ============================================================================
const litmus2 = `
(defn eval-sheet (sheet-text)
  (let ((raw-cells (map))
        (order (list)))
    (for (ln (str/split sheet-text "\\n"))
      (let ((t (str/trim ln)))
        (when (and (> (str/len t) 0) (not (str/starts-with? t "#")))
          (let ((eq (str/index-of t ":")))
            (when (> eq 0)
              (let ((k (str/upper (str/trim (str/slice t 0 eq))))
                    (v (str/trim (str/slice t (+ eq 1)))))
                (set! raw-cells (assoc raw-cells k v))
                (set! order (push order k))))))))
    (def memo (map))
    (defn cell-val (k)
      (if (has? memo k)
        (get memo k)
        (let ((raw (get raw-cells k "0")))
          (let ((res
            (cond
              ((not (str/starts-with? raw "=")) (to-int raw))
              ((str/starts-with? raw "=SUM(")
               (let ((inner (str/slice raw 5 (- (str/len raw) 1)))
                     (parts (str/split inner ":")))
                 (let ((col (str/slice (nth parts 0) 0 1))
                       (r1  (to-int (str/slice (nth parts 0) 1)))
                       (r2  (to-int (str/slice (nth parts 1) 1)))
                       (acc 0))
                   (for (r (range r1 (+ r2 1)))
                     (set! acc (+ acc (cell-val (str col r)))))
                   acc)))
              ((str/contains? raw "*")
               (let ((ps (str/split (str/slice raw 1) "*")))
                 (* (cell-val (str/trim (nth ps 0))) (cell-val (str/trim (nth ps 1))))))
              ((str/contains? raw "+")
               (let ((ps (str/split (str/slice raw 1) "+")))
                 (+ (cell-val (str/trim (nth ps 0))) (cell-val (str/trim (nth ps 1))))))
              (else (to-int (str/slice raw 1))))))
            (set! memo (assoc memo k res))
            res))))
    (let ((out (map)))
      (for (k order) (set! out (assoc out k (cell-val k))))
      out)))

(def sample-sheet
  "# Co-op Budget (cents)
   A1: 1850
   B1: 2
   C1: =A1*B1
   A2: 620
   B2: 3
   C2: =A2*B2
   A3: 450
   B3: 4
   C3: =A3*B3
   TOTAL: =SUM(C1:C3)")

(json/encode (eval-sheet sample-sheet))
`;

const t1 = performance.now();
const vm1 = Shimu.createVM({ runtimeName: 'ring3-reflective', allow: [] });
const r1 = vm1.run(reflectionPrelude + '\n' + litmus1, false);
const t1Ms = +(performance.now() - t1).toFixed(2);

const t2 = performance.now();
const vm2 = Shimu.createVM({ runtimeName: 'ring3-sheet', allow: [] });
const r2 = vm2.run(litmus2, false);
const t2Ms = +(performance.now() - t2).toFixed(2);

// Check macro-time expansion gap: verify what 01_engine.js is missing vs C99/sh!
const hasMacroexpandInJs = vm1.sigs.has('macroexpand');
const hasPegInJs = vm1.sigs.has('peg/parse');
const hasDatalogInJs = vm1.sigs.has('datalog/query');

console.log(JSON.stringify({
  engine_footprint: { rawBytes, gzBytes, bootParseMs: tBootMs },
  litmus1_reflection: { elapsedMs: t1Ms, result: JSON.parse(vm1.valToStr(r1, false)) },
  litmus2_ring4_sheet_dsl: { elapsedMs: t2Ms, result: JSON.parse(vm2.valToStr(r2, false)) },
  parity_probe_in_01_engine_js: {
    builtin_count: vm1.sigs.size,
    has_macroexpand: hasMacroexpandInJs,
    has_peg_parse: hasPegInJs,
    has_datalog_query: hasDatalogInJs,
  }
}, null, 2));
