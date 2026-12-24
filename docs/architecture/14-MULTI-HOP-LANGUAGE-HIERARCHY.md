# 14 — True Linux Multi-Hop `#!` Language Hierarchy & Brainfuck Proof (Experiment 15)

*Status: Executed & Passed (`allPassed: true`) across Blink (`chrome-159`), Gecko (`firefox-159`), AND WebKit (`webkit-27.2`) · Proves recursive `N`-hop `#!` chaining (`<= 8` hops), zero-boilerplate disposable domain DSLs powered by Ring-3 reflection, AND real Brainfuck running safely inside the exact same `ces-kernel/2` ABI.*

Driver: [`experiments/exp15_multihop_and_brainfuck.mjs`](../../lab/exp15_multihop_and_brainfuck.mjs) · Supervisor: [`experiments/r0_ref/shell.js`](../../lab/r0_ref/shell.js) · Ring-1 VM: [`experiments/scratch_01_engine_v2.js`](../../lab/scratch_01_engine_v2.js).

---

## 1. Why This Experiment Matters (Proving the Core Philosophy End-to-End)

the author's bedrock insight was:

> *"Right, so this is not a programming language. That's why Linux won and every programming language lost... It's a hierarchy of languages... C is the actual language of the kernel... And then you get the shell. And after the shell, you get the fucking disposable throwaway fucking languages that take themselves seriously. And then at some point you have things that are self-aware like Brainfuck, right? Which are actually aware of the charade."*

Until Loop 13, our earlier benchmarks had only exercised 2-hop chains (`leaf -> #!cas:01_engine_v2 -> #!js`). In Loop 12/13 we implemented true `N`-hop `sys/tail-json` framing inside `r0_ref/shell.js` (`prepareJsChainJob`, preserving every intermediate frame `[F_{k-2}, ..., F_0]` up to `MAX_SHEBANG_DEPTH = 8`) and tested **two genuinely stacked multi-hop hierarchies simultaneously** on one page across all 3 browser engines:

### Stack A — 4-Hop Reflective Neighborhood Lunch DSL
```text
[Leaf Post: friday-receipt]       3 plain human lines ("pizza 4500", "juice 1200", "salad 900") — ZERO JS/Lisp/HTML!
   └─ #!cas:<lunch-dsl>           20-line disposable DSL: defines generative LunchRow via (dsl/defrow ...) & Elm/TEA UI
        └─ #!cas:<shimu-dsl-kit>  Ring-3 macro kit: provides hygienic dsl/defrow + reflective (fields td) dsl/auto-table
             └─ #!cas:<01_engine> Ring-1 real hardened v5.1 scratch_01_engine_v2.js (61.5 KiB gz)
                  └─ #!js         Layer-0 confined zero-egress Worker silicon
```

### Stack B — 3-Hop Real Brainfuck Post (+ Infinite Brainfuck Bomb)
```text
[Leaf Post: bf-hi-ces]            Raw Brainfuck printing "Hi CES" (++++++++[>+++++++++<-]>. ...)
   └─ #!cas:<bf-interp>           32-line Brainfuck interpreter written in Shimu Lisp
        └─ #!cas:<01_engine>      Ring-1 real hardened scratch_01_engine_v2.js
             └─ #!js              Layer-0 confined zero-egress Worker silicon
```
And **Slot 3** mounts an adversarial Brainfuck post containing `+[]` (infinite loop on cell `0 = 1`) through the exact same 3-hop stack to prove fuel containment applies uniformly across arbitrary userland interpreters!

---

## 2. Empirical 3-Engine Results (`exp15_multihop_and_brainfuck.mjs`)

| Assertion | Chrome 159 (Blink) | Firefox 159 (Gecko) | WebKit 27.2 (Safari) |
|---|---:|---:|---:|
| **4-Hop Lunch DSL initial render:** reflective `(fields LunchRow)` emits `<th>dish</th><th>cents</th>` + `Total: 6600 \| Guests: 2 \| Per Guest: 3300` from 3 plain text lines | **PASS** | **PASS** | **PASS** |
| **4-Hop Interactive click:** clicking `+1 Guest` re-dispatches through the 4-hop chain -> `Total: 6600 \| Guests: 3 \| Per Guest: 2200` | **PASS** | **PASS** | **PASS** |
| **3-Hop Real Brainfuck:** executes raw Brainfuck inside Shimu inside confined Worker -> `BF stdout: Hi CES (runs=1)` (`21,404` Shimu steps, `381 KiB` alloc) | **PASS (`"Hi CES"`)** | **PASS (`"Hi CES"`)** | **PASS (`"Hi CES"`)** |
| **3-Hop Brainfuck interactive re-run:** clicking `Re-run BF` transitions cleanly to `runs=2` | **PASS** | **PASS** | **PASS** |
| **Hostile Infinite Brainfuck (`+[]`) containment:** halted cleanly by `scratch_01_engine_v2.js` dual fuel with zero UI freeze and zero impact on Slots 1 & 2 | **`E_FUEL_STEPS` (`500000`)** | **`E_FUEL_STEPS` (`500000`)** | **`E_FUEL_STEPS` (`500000`)** |

---

## 3. Two Subtle Engineering Lessons Uncovered Live by Running `exp15`

1. **Multi-Form `eval` Scope Idiom for Userland Chain Dispatchers:**
   - First attempt dispatched parsed forms via `(list/reduce (fn (_ f) (eval f)) nil forms)`. Because `(eval f)` executes in its caller's lexical `env` — here, the ephemeral call frame of `(fn (_ f) ...)` created fresh on each `list/reduce` iteration — `(def LunchRow ...)` defined in form 1 vanished before form 2 ran!
   - **Clean Lisp idiom:** `(eval (concat (list (quote do)) (parse src)))` evaluates all forms of the next `#!` hop sequentially inside one shared lexical scope, so macro-emitted `(def ...)` and `(defn ...)` bindings remain visible to every subsequent form in the hop!
2. **Wrapping-Cell Brainfuck Termination (`+[+]` vs `+[]`):**
   - Our first bomb test used `+[+]`, which naturally wraps an 8-bit tape cell (`1..255..0`) and halts in 256 iterations rather than looping forever. Switching to `+[]` (nonzero cell `1` never decremented) produced a true infinite Brainfuck loop, which `scratch_01_engine_v2.js` terminated deterministically at `500,000` steps across all 3 engines!
