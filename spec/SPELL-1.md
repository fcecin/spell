# SPELL/1 — The Spell Language and Machine Specification

| Field | Value |
|---|---|
| **Identifier** | `SPELL/1` |
| **Version** | `1.0-draft.1` |
| **Status** | Experimental Draft Specification |
| **Date** | 2026-12-24 |
| **License** | Public Domain (The Unlicense) |

---

## Abstract

`SPELL/1` specifies a minimal, recursive delegation protocol over immutable octet sequences (**tapes**), bounded by object-capability attenuation (**pins**) and terminated by an explicit, host-defined aperture (**the Translucent Floor**).

By design, `SPELL/1` defines no primitive data types, arithmetic operators, control-flow constructs, memory model, or I/O interfaces. As a standalone document, `SPELL/1` is an abstract formal specification. It acquires concrete physical execution semantics only when instantiated inside a **World** — a host environment that binds the Translucent Floor to a real substrate (e.g., an interpreter, bytecode VM, WebAssembly reactor, or native machine loader) and supplies an initial pin environment and resolver. Once bound to a World, behavior at the Floor is not undefined; it is **world-bound** — wholly determined by the physical machine executing that World.

---

## 1. Conventions and Normative Terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119 and RFC 8174.

Octet values are written in hexadecimal (`0x23`, `%x23`). Formal syntax uses Augmented Backus-Naur Form (ABNF, RFC 5234). Mathematical inference rules use big-step operational semantics notation ($\langle \text{config} \rangle \Downarrow \text{result}$).

---

## 2. Fundamental Domain Model

A `SPELL/1` system consists of six domain entities:

1. **Tape ($T \in \text{Octet}^*$):** An immutable, finite sequence of zero or more 8-bit octets.
2. **True Name ($\text{id}(T)$):** The lowercase 64-character hexadecimal SHA-256 digest (FIPS 180-4) of the exact raw octets of $T$. Two tapes with identical octets have identical True Names.
3. **Pin Environment ($P$):** A finite mapping from non-empty UTF-8 **port names** to opaque capabilities, together with any host-enforced resource budgets (fuel, memory, wall-clock bounds). The empty pin environment is denoted $\emptyset$.
4. **Resolver ($R : \text{Ref} \rightharpoonup \text{Tape}$):** A partial function mapping a header reference string $r$ to a Tape $T$, or failing with `E_NOT_FOUND` or `E_INTEGRITY`.
5. **World ($W = \langle \text{FLOOR}_W, \text{apply}_W, P_0, R_0, \mathcal{L}_W \rangle$):** A concrete instantiation of `SPELL/1` providing:
   - $\text{FLOOR}_W$: the Floor evaluator for tapes that do not begin with `#!`.
   - $\text{apply}_W$: the Machine application relation applying a booted Machine $M$ to `(body, param)`.
   - $P_0$: the root pin environment granted to a top-level boot.
   - $R_0$: the root resolver.
   - $\mathcal{L}_W$: finite resource limits, including maximum delegation depth $D_{\max}$.
6. **Machine ($M$):** Any value produced within World $W$ for which $\text{apply}_W(M, b, a)$ is defined. A Machine MAY return another Machine (forming a multi-layer tower) or any terminal value / live instance defined by $W$.

---

## 3. Lexical Syntax of a Tape

Every Tape $T$ is partitioned strictly at octet offset `0` into either a **Delegated Tape** or a **Floor Tape**.

### 3.1 Formal ABNF Grammar

```abnf
tape           = delegated-tape / floor-tape

; A delegated tape MUST begin at octet offset 0 with 0x23 0x21 ("#!").
; When matching the entire octet sequence of T, omitting [ LF body ] means
; the header ends at end-of-tape with an empty body.
delegated-tape = MAGIC *WSP ref [ 1*WSP param ] *WSP [ CR ] [ LF body ]

; A floor tape is ANY octet sequence that does NOT begin with 0x23 0x21.
; This partition is exhaustive and disjoint from delegated-tape.
floor-tape     = ""
               / %x00-22 *OCTET
               / %x24-FF *OCTET
               / %x23 ( "" / %x00-20 *OCTET / %x22-FF *OCTET )

MAGIC          = %x23.21                     ; ASCII "#" followed by "!"
WSP            = %x20 / %x09                 ; ASCII SP or HTAB
CR             = %x0D                        ; ASCII Carriage Return
LF             = %x0A                        ; ASCII Line Feed
OCTET          = %x00-FF

; ref: non-empty UTF-8 token with no whitespace or control characters.
ref            = 1*header-char

; param: optional trimmed opaque UTF-8 argument tail; MAY contain internal WSP,
;        MUST NOT begin or end with WSP, MUST NOT contain CR, LF, NUL, or CTL.
param          = header-char *( *WSP header-char )

; header-char: printable ASCII (0x21..0x7E) or valid non-ASCII UTF-8 scalar
;              excluding C0 controls (U+0000..U+001F), DEL (U+007F),
;              and C1 controls (U+0080..U+009F).
header-char    = %x21-7E / UTF8-NONASCII-NO-C1

; body: exact untouched suffix after the first LF (0x0A).
body           = *OCTET
```

Where `UTF8-NONASCII-NO-C1` denotes any well-formed UTF-8 encoding (RFC 3629) of a Unicode scalar value $c \ge \text{U+00A0}$ (excluding surrogates `U+D800..U+DFFF`).

### 3.2 Normative Parsing Rules

1. **Offset-Zero Inspection (No BOM Stripping):** Implementations MUST inspect octet offsets `0` and `1` of the raw Tape $T$. A UTF-8 Byte Order Mark (`0xEF 0xBB 0xBF`) MUST NOT be stripped prior to inspection; a tape beginning with `0xEF 0xBB 0xBF 0x23 0x21` is a `floor-tape`, NOT a `delegated-tape`.
2. **Fail-Closed Header Validation (`E_BAD_HEADER`):** Any tape beginning with `0x23 0x21` that does NOT conform to `delegated-tape` MUST be rejected with `E_BAD_HEADER`. Specifically, an implementation MUST reject and MUST NOT fall through to `FLOOR` when:
   - `ref` is empty (e.g., `#!`, `#!\n`, `#!   \r\n`);
   - Line 0 contains invalid UTF-8 sequences;
   - Line 0 contains NUL (`0x00`), DEL (`0x7F`), C0 controls other than `HTAB` (`0x09`) and trailing `CR` (`0x0D`) immediately before `LF`/`EOF`, or C1 controls (`U+0080..U+009F`);
   - a bare `CR` (`0x0D`) appears anywhere in Line 0 except immediately preceding the first `LF` (`0x0A`) or `EOF`.
3. **Header Line Length Limit:** A World MUST accept Line-0 headers of at least `4096` octets and MAY enforce a finite upper bound $H_{\max} \ge 4096$, rejecting longer headers with `E_BAD_HEADER`.
4. **Opaque `param`:** When `param` is absent, it defaults to the empty string `""`. `SPELL/1` performs NO shell quoting, backslash unescaping, or word-splitting on `param`; interpretation of `param` belongs entirely to the resolved Machine.
5. **Verbatim Body Preservation:** For a `delegated-tape`, `body` MUST be the exact octet suffix starting at `index(first LF) + 1` (or the empty octet sequence `""` if no `LF` exists in $T$). Implementations MUST NOT normalize `\r\n` to `\n`, strip trailing whitespace, or require `body` to be valid UTF-8.
6. **Binary Safety of Floor Tapes:** Because `floor-tape` accepts arbitrary octets not starting with `0x23 0x21`, binary formats (e.g., WebAssembly `\x00asm`, ELF `\x7fELF`, compressed bytecode) fall cleanly through to `FLOOR` without encoding corruption.

---

## 4. Reference Resolution (`R`)

A `ref` extracted from Line 0 falls into one of two classes:

### 4.1 Content-Addressed References (True Names)

A `ref` matching the exact form:

```abnf
cas-ref = "/c/" 64HEXDIG-LOWER
HEXDIG-LOWER = %x30-39 / %x61-66             ; '0'-'9' or 'a'-'f'
```

names the unique Tape whose SHA-256 True Name equals the 64 lowercase hexadecimal digits.

- A Level-1+ conforming Resolver MUST compute $\text{SHA-256}(T)$ on the retrieved raw octets before returning $T$.
- If the computed digest does not equal the requested 64-hex digest, the Resolver MUST fail closed with `E_INTEGRITY` and MUST NOT pass $T$ to `boot`.
- Uppercase hex digits in `/c/...` are NOT canonical True Names; a Resolver MUST NOT silently rewrite them unless explicitly documented by its World profile.

### 4.2 World-Scoped Symbolic References

Any `ref` not matching `cas-ref` (e.g., `arcade`, `md`, `crt.spell`, `/k/<key>/head`) is a **world-scoped symbolic reference** resolved solely by $R$.

- A Resolver backed by a filesystem or hierarchical store MUST confine resolution to its configured root and MUST reject path-traversal escapes (`..`, NUL bytes, symlink escapes outside root) with `E_NOT_FOUND` or `E_BAD_HEADER`.
- A Resolver MUST NOT execute code from the target tape as a side effect of resolving it.
- Within a single `boot` invocation, resolving the same `cas-ref` MUST return identical octets; resolving the same symbolic `ref` SHOULD be snapshot-consistent for the duration of that boot.

### 4.3 Cycle Detection and Depth Bounds

- During a `boot` evaluation, the runtime MUST track the active delegation ancestry set $S$ containing the True Name $\text{id}(T)$ of every tape currently being booted on the call stack.
- Before booting a resolved parent tape $T_p$, if $\text{id}(T_p) \in S$, `boot` MUST terminate immediately with `E_CYCLE`. Tracking by $\text{id}(T)$ catches both direct self-cycles (`A -> A`) and aliased cycles (`A -> B -> alias_of_A`).
- A World MUST enforce a finite maximum delegation depth $D_{\max} \ge 16$. If delegation nesting depth exceeds $D_{\max}$, `boot` MUST fail closed with `E_DEPTH`.

---

## 5. Operational Semantics

A top-level evaluation begins at $\langle T, P_0, R_0, \emptyset, 0 \rangle$ within World $W$.

### 5.1 Big-Step Inference Rules

**Rule `(E-FLOOR)` — Translucent Floor Exit:**

$$\frac{
  T \in \text{floor-tape}
  \qquad
  \text{FLOOR}_W(T,\; P,\; R,\; \text{boot}_W) \Downarrow v
}{
  \langle T,\; P,\; R,\; S,\; d \rangle \Downarrow v
}$$

**Rule `(E-DELEGATE)` — Recursive Vertical Delegation:**

$$\frac{
  \begin{array}{c}
    T = \texttt{\#!}\; r\; [a]\; \backslash\text{n}\; b
    \qquad
    d < D_{\max}
    \qquad
    R(r) = T_p
    \qquad
    \text{id}(T_p) \notin S \cup \{\text{id}(T)\}
    \\[4pt]
    \langle T_p,\; P,\; R,\; S \cup \{\text{id}(T)\},\; d + 1 \rangle \Downarrow M
    \qquad
    \text{apply}_W(M,\; b,\; a) \Downarrow v
  \end{array}
}{
  \langle T,\; P,\; R,\; S,\; d \rangle \Downarrow v
}$$

### 5.2 Semantic Properties

1. **Left-Associative Curried Composition:** For a chain $T_n \xrightarrow{\#!} T_{n-1} \xrightarrow{\#!} \dots \xrightarrow{\#!} T_1 \xrightarrow{\#!} T_0$ where $T_0$ is a `floor-tape`, evaluation proceeds strictly from the Floor upward:
   $$M_0 = \text{FLOOR}_W(T_0, P, R, \text{boot}_W)$$
   $$M_1 = \text{apply}_W(M_0, b_1, a_1), \quad \dots, \quad v = \text{apply}_W(M_{n-1}, b_n, a_n)$$
   Each intermediate tape $T_k$ receives the output of $T_{k-1}$'s Machine and MAY transform syntax, restrict capabilities, or return a specialized Machine $M_k$ for $T_{k+1}$.
2. **Non-Machine Rejection (`E_NOT_MACHINE`):** In `(E-DELEGATE)`, if $T_p$ evaluates to a value $M$ for which $\text{apply}_W(M, b, a)$ is not defined in World $W$, `boot` MUST fail closed with `E_NOT_MACHINE`. (By contrast, a top-level `floor-tape` evaluated via `(E-FLOOR)` MAY return any value, Machine or non-Machine.)
3. **Recursive Sub-Booting (`boot_W`):** Because $\text{FLOOR}_W$ receives $\text{boot}_W$, a Machine MAY attenuate its pin environment $P' \preceq P$ and/or wrap its resolver $R'$ and recursively invoke $\text{boot}_W(T_{\text{child}}, P', R')$ to implement sandbox wrappers, multi-file imports, or nested worlds.
4. **Permitted Optimizations (Stage Collapse, Batching, and Pre-JIT):**
   A conforming World MAY optimize execution by:
   - batching consecutive hops belonging to the same Machine family,
   - collapsing multi-layer compile-time macros into flat bytecode, or
   - dispatching a known True Name $\text{id}(T)$ to a pre-compiled native implementation ("Pre-JIT"),

   **if and only if** the optimized execution is observationally equivalent to step-by-step `(E-FLOOR)` / `(E-DELEGATE)` evaluation across outputs, capability invocations, resource exhaustion (`E_FUEL`), and error classes.

---

## 6. The Translucent Floor Contract

The `else` boundary of `SPELL/1` — rule `(E-FLOOR)` — is intentionally **translucent**: the specification declares exactly *where* its authority ends and *where* the host World's physical substrate begins.

### 6.1 World-Bound Physics (Not Undefined Behavior)

`SPELL/1` has **no undefined behavior**. Instead, semantics are cleanly partitioned into two domains:

- **Spec-Defined Domain:** Everything in Sections 3, 4, 5, 7, and 8 (header syntax, octet preservation, True Name hashing, cycle/depth enforcement, delegation order, capability non-amplification, and fail-closed error classes). Every conforming World MUST agree identically on this domain.
- **World-Bound Domain:** The behavior of $\text{FLOOR}_W(T, P, R, \text{boot}_W)$ and the concrete representation of Machines, values, and pin protocols. Within a specific World $W$, this behavior is **completely defined** by the physical runtime and World Binding Profile of $W$.

### 6.2 Portability Boundary

- **Floor-Touching Tapes (`depth = 0`, no `#!`):** Inherently **world-bound**. Moving a `floor-tape` to a World with a different Floor substrate (e.g., from Shimu to LuaJIT or Rust/Wasm) requires porting or re-implementing that Floor adapter in the target World's native substrate.
- **Delegated Tapes (`depth >= 1`, starting with `#!`):** **World-independent** with respect to any pair of Worlds $W_1, W_2$ whose Floors provide observationally equivalent Machines for the referenced `ref` and compatible pin protocols. Changing the Floor substrate beneath a Machine adapter does not require altering a single octet of any tape stacked above it.

### 6.3 Requirements for a Conforming World Binding Profile

To claim conformance as a `SPELL/1` World, an implementation MUST accompany itself with a **World Binding Profile** specifying:

1. **Floor Substrate:** The exact language, bytecode, or binary format accepted by $\text{FLOOR}_W$ (including version and determinism/isolation guarantees).
2. **Machine Applicability:** Which values in $W$ satisfy $\text{apply}_W(M, b, a)$ and how `(body, param)` are delivered to $M$.
3. **Pin Protocol and Root Pin Set ($P_0$):** How a Machine invokes a port in $P$, what error is raised on an absent port (`E_NO_PIN`), and which pins exist in $P_0$.
4. **Resolver Policy ($R_0$):** How symbolic refs map to tapes, whether Level-1 `/c/<sha256>` resolution is supported, and confinement boundaries.
5. **Resource Bounds ($\mathcal{L}_W$):** Concrete values or configurability of $D_{\max}$, header limit $H_{\max}$, step/fuel budgets, and memory ceilings (`E_FUEL`).

---

## 7. Capability and Containment Model

`SPELL/1` enforces an object-capability (**OCap**) containment model across delegation layers:

1. **No Ambient Authority:** A World MUST NOT grant external side-effecting capabilities (filesystem, network, display, audio, system clock, OS processes) to any delegated tape except through pins explicitly present in $P$.
2. **Capability Non-Amplification Invariant:** No Machine booted with pin environment $P$ may exercise or grant host authority not already reachable through $P$ (or through pure in-memory computation bounded by $\mathcal{L}_W$). A Machine MAY:
   - omit pins when delegating ($P' \subset P$),
   - wrap a pin with an attenuated proxy (e.g., cropping a viewport, read-only filtering, rate limiting), or
   - synthesize a purely virtual in-memory pin backed by zero host authority.
3. **0-Pin Sealing:** Every conforming World MUST support invoking $\text{boot}_W(T, \emptyset, R)$. Under $P = \emptyset$, any attempt to invoke a missing pin MUST fail closed with `E_NO_PIN`.
4. **Zero-Clock Tapes:** A Machine is NOT required to execute code from `body`. A Machine MAY treat `body` strictly as passive, inert data (e.g., static Markdown prose, CSV tables, configuration records) — executing **zero** instructions derived from `body` while still participating fully in `#!` delegation, True Name sealing, and World inspection.

---

## 8. Normative Error Taxonomy

A conforming World MUST fail closed on every condition below, reporting a distinguishable error corresponding to these canonical classes (exact host exception/return syntax is World-bound):

| Error Class | Trigger Condition |
|---|---|
| `E_BAD_HEADER` | Tape starts with `0x23 0x21` (`#!`), but Line 0 is empty, malformed UTF-8, exceeds $H_{\max}$, or contains forbidden control octets / mid-line `CR`. |
| `E_NOT_FOUND` | Resolver $R(r)$ cannot locate a tape for `ref` (or rejected a confinement/traversal violation). |
| `E_INTEGRITY` | A `/c/<64-hex>` tape's computed `SHA-256(T)` does not match the requested hex digest. |
| `E_CYCLE` | Active boot ancestry set $S$ already contains $\text{id}(T_p)$ (direct or aliased `#!` cycle). |
| `E_DEPTH` | Delegation depth exceeds $D_{\max}$. |
| `E_NOT_MACHINE` | Resolved parent tape $T_p$ evaluated cleanly, but its result is not applicable via $\text{apply}_W$. |
| `E_NO_PIN` | A tape or Machine attempted to invoke a capability port absent from its pin environment $P$. |
| `E_FUEL` | Execution exceeded a World resource limit (instruction fuel, memory ceiling, or time budget). |
| `E_FLOOR` | A World-bound syntax, type, or runtime failure occurred inside $\text{FLOOR}_W$ or an executing Machine. |

---

## 9. Conformance Levels and Normative Test Vectors

### 9.1 Conformance Levels

- **Level 0 (Core Bootloader):** Implements Sections 3, 4.2, 4.3, 5, 6, 7, and 8 (`E_BAD_HEADER`, `E_NOT_FOUND`, `E_CYCLE`, `E_DEPTH`, `E_NOT_MACHINE`, `E_NO_PIN`, `E_FUEL`, `E_FLOOR`), accompanied by a World Binding Profile.
- **Level 1 (Content-Addressed):** Satisfies Level 0 plus Section 4.1 (`/c/<64-hex>` resolution with mandatory SHA-256 verification and `E_INTEGRITY`).
- **Level 2 (Introspectable World):** Satisfies Level 1 plus preserves full vertical lineage metadata $[(r_0, \text{id}(T_0)), \dots, (r_n, \text{id}(T_n))]$ and supports attenuated proxy pins across delegation hops.

### 9.2 Mandatory Conformance Test Vectors

Every Level-0+ implementation MUST pass vectors `TV-01` through `TV-10`; Level-1+ implementations MUST additionally pass `TV-11` and `TV-12`. Octets are shown using C/hex escapes.

| ID | Input Tape Octets (`T`) | Expected Parsing / Outcome |
|---|---|---|
| `TV-01` | `""` (empty, 0 octets) | Classified as `floor-tape`; passed to `FLOOR_W`. |
| `TV-02` | `"#"` (1 octet, `0x23`) | Classified as `floor-tape`; passed to `FLOOR_W`. |
| `TV-03` | `"\xef\xbb\xbf#! m\nbody"` | UTF-8 BOM at offset 0: MUST be `floor-tape` (NOT delegated!). |
| `TV-04` | `"\x00asm\x01\x00\x00\x00"` | Binary payload: MUST be `floor-tape` untouched. |
| `TV-05` | `"#!\nhello"` and `"#!   \r\nhello"` | Empty `ref`: MUST fail closed with `E_BAD_HEADER` (MUST NOT hit `FLOOR_W`). |
| `TV-06` | `"#! m\x00x\nbody"` and `"#! m\rx\nbody"` | Forbidden NUL / mid-line CR in Line 0: MUST fail closed with `E_BAD_HEADER`. |
| `TV-07` | `"#!  m   p1 p2  \r\nA\r\nB"` | Delegated: `ref = "m"`, `param = "p1 p2"`, `body = "A\r\nB"` (exact CRLF preserved inside `body`!). |
| `TV-08` | `"#! m"` (no trailing LF) | Delegated: `ref = "m"`, `param = ""`, `body = ""` (0 octets). |
| `TV-09` | `A = "#! B\n"`, `B = "#! A\n"` (and `C = "#! alias_of_C\n"`) | MUST fail closed with `E_CYCLE`. |
| `TV-10` | Chain of length $D_{\max} + 1$ delegating to non-cyclic tapes | MUST fail closed with `E_DEPTH`. |
| `TV-11` | `T = "#! /c/<sha256(M)>\nx"` where `R` serves intact `M` | Level 1: SHA-256 verified; boots `M` and applies `(b="x", a="")`. |
| `TV-12` | `T = "#! /c/<sha256(M)>\nx"` where `R` serves `M` with 1 flipped bit | Level 1: MUST fail closed with `E_INTEGRITY`; MUST NOT execute corrupted `M`. |

---

## 10. Non-Goals (Explicitly Out of Scope for `SPELL/1`)

The following concerns are deliberately excluded from `SPELL/1` so they remain replaceable either in Worlds or in userland `#!` tongues:

1. **No Mandatory Body Syntax:** `SPELL/1` does not prescribe Lisp, Forth, braces, S-expressions, Markdown, CSV, or binary bytecode inside `body`.
2. **No Mandatory Host Runtime:** `SPELL/1` does not prescribe Shimu, JavaScript, WebAssembly, LuaJIT, Rust, or POSIX.
3. **No Mandatory Pin Vocabulary:** Port names such as `"crt"`, `"stdio"`, `"cas"`, `"room"`, or `"http"` belong to World profiles and userland driver spells, not to `SPELL/1`.
4. **No Global Naming Authority:** Symbolic refs (`arcade`, `md`) are World-local; global cross-world permanence belongs to content-addressed True Names (`/c/<sha256>`).
