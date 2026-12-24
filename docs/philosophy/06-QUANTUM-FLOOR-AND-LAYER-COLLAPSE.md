# 06 — The Quantum Floor, Linguistic Rendezvous & Layer Collapse

*Captured from voice notes (2026-12-24) — pushing `spell` past "4 rules" down to actual wire-level physics.*

---

## 1. Even `#!` Is Too High-Level to Be a Core Rule

The current `ext/spell/machine.shimu` still smuggles in a whole surface language before Byte 0: `#!`, `use`, `reader`, `opcode`, `on`, `if`/`else`, `while`, `reg`/`local`/`set`, `;`, `{ }`, `( )`. That is convenient, not fundamental.

What is the **actual lowest physical floor** — the "quantum physics of wires in a processor" on a UTF-8 byte tape?

- **One UTF-8 byte tape + cursor (`pos`)**
- **Flat cell memory / stack**
- **~15–20 wire-level CPU operations** (`read-byte`, `define`, `immediate`, `load`, `store`, `+`, `-`, `*`, `/`, `=`, `<`, `jz`, `jmp`, `call`, `ret`, **`pin`**)
- **One mutable reader vector (`*read*`):** at Byte 0, the boot loop does not know what `#!`, `;`, `if`, `{`, or `(` are. It simply invokes `(*read*)` to pull the next word/action off the tape and runs it.

Everything we thought was "the language" becomes **Layer 1+ spells**:
- **`;` (comments):** a 2-line immediate word that advances `pos` to `\n`.
- **`#!` (shebang / vertical node jump):** a 3-line immediate word that reads the node ref to `\n`, fetches it through `pin`, and runs it before Byte 1.
- **`if`, `while`, `{ }`, `( )`, `reader`, `opcode`, `on`:** Layer 2 userland syntax built directly out of Layer 1.

---

## 2. Two Laws That Defeat the "100 Billion Layers" Trap

Why doesn't starting at the wire floor turn into a slow, unexpressible lambda-calculus tarpit?

1. **The Linguistic Rendezvous (Hardware Pins = Memory-Mapped I/O / BIOS):**
   You never derive a CRT screen or a WebSocket from Church numerals. Just as a bare CPU has memory-mapped I/O ports and a BIOS ROM, the quantum floor has **one `pin` instruction** — a direct physical rendezvous with host silicon (`crt`, `audio`, `fs`, `cas`, `room`). Zero grammar layers stand between wire physics and real hardware.
2. **Layer Collapse (Compile-Time Staging / Partial Evaluation / JIT):**
   Adding 5 or 10 grammar layers (`seed` → `boot` → `spell0` → `crt` → `arcade` → `platformer` → `level-1`) does **not** mean 10× runtime overhead — *provided* each layer compiles the bytes of the layer above it straight down into flat Level-0 instructions (the First Futamura Projection / Forth immediate words).
   - We already proved this empirically with `crt.spell`: as a runtime wrapper (`opcode hw.rect`), 1 extra layer caused a **2×–2.7× slowdown**; as a read-time macro (`reader hw.` compiling straight to `pin "crt"`), the entire driver layer **evaporated at runtime**.
   - With a true flat bytecode / JIT target at Level 0, **10 vertical grammar layers collapse into 1 flat loop at runtime**.

---

## 3. The Engineering Sweet Spot

Going all the way down to raw bits / SKI combinators hurts legibility and error reporting without adding power. The real sweet spot (the Forth / 6502 / VPRI Maru floor) is **byte-addressed UTF-8 words + ~15–20 wire ops + one mutable `*read*` vector + `pin`**, paired with a **live navigable layer-IDE microscope** where clicking any `#!`, macro, or opcode walks straight down the vertical tower to the exact layer that invented it.

---

## 4. Empirical Proof (`lab/exp15_quantum_floor.shimu`)

Verified bit-exact on **both** native C Shimu (`15/15 PASSED`) and `shimu.wasm` (`wasm32`, `15/15 PASSED`):

- **Zero grammar smuggling:** At Byte 0 (before Layer 1), `;`, `#!`, `if`, and `"` are all rejected with `unknown word`.
- **Self-invented `#!`:** Layer 1 (`boot.q`) invents `if/else/then`, `begin/while/repeat`, `;`, `"` strings, and `#!` (8 lines calling `pin "vfs" "read"` + `eval-str`).
- **Mutable `*read*` vector (`set-reader`):** Userland hijacks the 4-line Level-0 boot loop to parse zero-space `@hello` / `@world!` straight off the raw byte tape and delegate normal words back to `default-step`.
- **100% Stage Collapse verified by disassembly:** Booting `#! game` → `#! stage` → `#! arcade` → `#! crt` compiles Layer-5 `draw-frame` (`67` flat ops) and Layer-3 ASCII-art `sprite star` with **ZERO `OP_CALL` to Layers 1, 2, 3, or 4** — every grammar layer evaporates into flat `LIT / LOAD / STORE / PRIM / JZ / JMP / PIN`.
- **Measured 5-layer vs raw Level-0 cost:**
  - Native C `shimu`: `601 ms` (5 layers) vs `557 ms` (raw Level 0) = **`1.08×`**
  - Browser/Node `shimu.wasm`: `865 ms` (5 layers) vs `806 ms` (raw Level 0) = **`1.07×`**
- **Honest next seam:** All 5 layers collapse cleanly to Level 0 with ~0% layer tax; the remaining runtime cost (~`120 ms` per `57,013` stack ops) is strictly from interpreting Level 0 itself in immutable-list Shimu Lisp (`spush!`/`spop!`). Dropping Level 0's 50-line flat `while (ip < n)` loop into C/Wasm (or compiling it via `cc/compile` → `wasm32`) turns those exact 57,013 collapsed ops into sub-millisecond bare-metal execution — while keeping Layers 1..N 100% pure UTF-8 `.spell`.

