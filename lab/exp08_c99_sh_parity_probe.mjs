// exp08_c99_sh_parity_probe.mjs
// Empirical Triple-Runtime Parity & Performance Benchmark:
// Runs the EXACT same Shimu generative-record + recursive-sum-type + macro-hygiene + lunch-counteroffer
// program across ALL THREE Shimu runtimes:
//   1. Native C99 (`./shimu`)
//   2. Pure POSIX /bin/sh (`./shimu --pure-sh`)
//   3. Browser JS (`src/web/01_engine.js`)
// Verifies bit-for-bit identical output & measures exact execution latency!

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const prog = `
; Unified Triple-Runtime Test: Generative Records + Recursive Sum Type + Macro Hygiene + Lunch Split
(def _next-td-id 0)
(defn record/define (name mod-tag fields)
  (set! _next-td-id (+ _next-td-id 1))
  (map "__kind" "record-type" "id" _next-td-id "name" name "mod" mod-tag "fields" fields))

(defn record/make (td kv)
  (let ((slots (list)))
    (for (f (get td "fields"))
      (let ((fnm (get f "name")))
        (if (has? kv fnm)
          (set! slots (push slots (get kv fnm)))
          (if (get f "has_default" false)
            (set! slots (push slots ((get f "default_thunk"))))
            (error (str "missing required field " (get td "name") "." fnm))))))
    (map "__kind" "record" "td" td "slots" slots)))

(defn record/eq? (a b)
  (and (= (get (get a "td") "id") (get (get b "td") "id"))
       (= (get a "slots") (get b "slots"))))

(def ModA_Point (record/define "Point" "modA"
  (list (map "name" "x" "type" "int") (map "name" "y" "type" "int"))))
(def ModB_Point (record/define "Point" "modB"
  (list (map "name" "x" "type" "int") (map "name" "y" "type" "int")
        (map "name" "z" "type" "int" "has_default" true "default_thunk" (fn () 0)))))

(def pA (record/make ModA_Point (map "x" 3 "y" 4)))
(def pB (record/make ModB_Point (map "x" 3 "y" 4)))

(def Lit (record/define "Lit" "expr" (list (map "name" "v" "type" "int"))))
(def Add (record/define "Add" "expr" (list (map "name" "l" "type" "Expr") (map "name" "r" "type" "Expr"))))
(defn eval-expr (e)
  (let ((td (get e "td")) (sl (get e "slots")))
    (if (= (get td "id") (get Lit "id"))
      (nth sl 0)
      (+ (eval-expr (nth sl 0)) (eval-expr (nth sl 1))))))
(def ast (record/make Add (map "l" (record/make Lit (map "v" 19)) "r" (record/make Lit (map "v" 23)))))

; Free-identifier hygiene check via captured lexical builtin
(def _h-len len)
(defmacro safe-count (xs)
  (let ((g (gensym "xs")))
    \`(let ((,g ,xs)) (_h-len ,g))))
(def hygiene-ok (let ((len 999999)) (safe-count '(10 20 30))))

; 11-neighbor lunch math
(def budgets '(2500 2500 2500 2500 2500 2500 2500 2000 2000 2000 2000))
(def n (len budgets))
(def total (+ (* n 1800) 2400))
(def eq-share (/ (+ total (- n 1)) n))
(def dropped (len (list/filter (fn (b) (< b eq-share)) budgets)))

(println (json/encode (map
  "pA_eq_pB" (record/eq? pA pB)
  "pB_z" (nth (get pB "slots") 2)
  "ast_eval" (eval-expr ast)
  "hygiene" hygiene-ok
  "lunch_total" total
  "lunch_dropped" dropped)))
`;

const tmpFile = path.join(os.tmpdir(), `shimu-parity-${process.pid}.shimu`);
fs.writeFileSync(tmpFile, prog, 'utf8');

try {
  // 1. Native C99
  const tC0 = performance.now();
  const outC = execFileSync('../shimu/shimu', ['--allow', '', tmpFile], { encoding: 'utf8' }).trim();
  const msC = +(performance.now() - tC0).toFixed(2);

  // 2. Pure POSIX /bin/sh
  const tSh0 = performance.now();
  const outSh = execFileSync('../shimu/shimu', ['--pure-sh', '--allow', '', tmpFile], { encoding: 'utf8' }).trim();
  const msSh = +(performance.now() - tSh0).toFixed(2);

  // 3. Browser JS (01_engine.js)
  const engineSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');
  const scope = {};
  (new Function('globalThis', engineSrc))(scope);
  const tJs0 = performance.now();
  const vm = scope.Shimu.createVM({ runtimeName: 'browser-js', allow: [] });
  vm.run(prog, false);
  const outJs = vm.stdout.join('').trim();
  const msJs = +(performance.now() - tJs0).toFixed(2);

  console.log(JSON.stringify({
    bit_for_bit_identical: (outC === outSh && outSh === outJs),
    canonical_output: JSON.parse(outJs),
    timings_ms: { c99_cli: msC, pure_posix_sh_cli: msSh, browser_js_vm: msJs },
    raw_outputs: { outC, outSh, outJs },
  }, null, 2));
} finally {
  fs.unlinkSync(tmpFile);
}
