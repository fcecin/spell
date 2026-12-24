# SPELL/1 — The Spell Language and Machine Specification

| Field | Value |
|---|---|
| **Identifier** | `SPELL/1` |
| **Version** | `1.0-rc.1` |
| **Status** | Release Candidate Specification |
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
3. **Pin Environment ($P$):** A finite mapping from non-empty UTF-8 **port names** to opaque capability handlers, paired with monotonically attenuated host resource bounds $\mathcal{L}$ (depth $D_{\max}$, fuel, memory, wall-clock ceilings). The empty pin environment is denoted $\emptyset$. Pin environments carry **capabilities** (callable authority handles), never untyped mutable flags that let inner layers re-enable revoked authority.
4. **Resolver ($R : \text{Ref} \rightharpoonup \text{Tape}$):** A partial function mapping a header reference string $r$ to a Tape $T$, or failing with `E_NOT_FOUND` or `E_INTEGRITY`. The empty resolver $\emptyset_R$ fails all lookups with `E_NOT_FOUND`.
5. **World ($W = \langle \text{FLOOR}_W, \text{apply}_W, P_0, R_0, \mathcal{L}_W \rangle$):** A concrete instantiation of `SPELL/1` providing:
   - $\text{FLOOR}_W$: the Floor evaluator for tapes that do not begin with `#!`.
   - $\text{apply}_W$: the Machine application relation applying a booted Machine $M$ to `(body, param, P, R, boot_W)`.
   - $P_0$: the root pin environment granted to a top-level boot.
   - $R_0$: the root resolver.
   - $\mathcal{L}_W$: finite resource limits, including maximum delegation depth $D_{\max} \ge 16$ and header limit $H_{\max} \ge 4096$.
6. **Machine ($M$):** Any value produced within World $W$ for which $\text{apply}_W(M, b, a, P, R, \text{boot}_W)$ is defined. A Machine MAY return another Machine (forming a multi-layer tower) or any terminal value / live instance defined by $W$.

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
3. **Header Line Length Limit:** A World MUST accept Line-0 headers of at least `4096` octets and MUST enforce a finite upper bound $H_{\max} \ge 4096$, rejecting longer headers with `E_BAD_HEADER`.
4. **Opaque `param`:** When `param` is absent, it defaults to the empty string `""`. `SPELL/1` performs NO shell quoting, backslash unescaping, or word-splitting on `param`; interpretation of `param` belongs entirely to the resolved Machine.
5. **Verbatim Binary-Safe Body Preservation:** For a `delegated-tape`, `body` MUST be the exact octet suffix starting at `index(first LF) + 1` (or the empty octet sequence `""` if no `LF` exists in $T$). Implementations MUST NOT normalize `\r\n` to `\n`, strip trailing whitespace, truncate on NUL (`0x00`), or require `body` to be valid UTF-8.
6. **Binary Safety of Floor Tapes:** Because `floor-tape` accepts arbitrary octets not starting with `0x23 0x21`, binary formats (e.g., WebAssembly `\x00asm`, ELF `\x7fELF`, compressed bytecode) fall cleanly through to `FLOOR` without encoding corruption.

---

## 4. Reference Resolution (`R`)

A `ref` extracted from Line 0 falls into one of two disjoint namespaces:

### 4.1 Reserved Content-Addressed Namespace (`/c/`)

The prefix `/c/` is **strictly reserved** for Content-Addressed True Names matching the exact grammar:

```abnf
cas-ref = "/c/" 64HEXDIG-LOWER
HEXDIG-LOWER = %x30-39 / %x61-66             ; '0'-'9' or 'a'-'f'
```

- A Level-1+ conforming Resolver MUST compute $\text{SHA-256}(T)$ on the retrieved raw octets before returning $T$.
- If the computed digest does not equal the requested 64-hex digest, the Resolver MUST fail closed with `E_INTEGRITY` and MUST NOT pass $T$ to `boot`.
- Any `ref` beginning with `/c/` that does NOT match `cas-ref` (e.g., uppercase hex `/c/ABCD...`, truncated digest, or `/c/..`) MUST fail closed with `E_BAD_HEADER` and MUST NOT silently fall through to unverified symbolic resolution.
- If a symbolic alias driver resolves a symbolic name to a `cas-ref`, the resulting octets MUST still undergo SHA-256 verification before being returned (`E_INTEGRITY` on mismatch).

### 4.2 World-Scoped Symbolic References

Any `ref` not beginning with `/c/` (e.g., `arcade`, `md`, `crt.spell`, `gh:owner/repo@ref/path`) is a **world-scoped symbolic reference** resolved solely by $R$.

- A Resolver backed by a filesystem or hierarchical store MUST confine resolution to its configured root and MUST reject absolute paths, `..` traversal, NUL bytes, and symlink escapes outside root with `E_NOT_FOUND`.
- A Resolver MUST NOT execute code from the target tape as a side effect of resolving it.
- Within a single top-level `boot` invocation, resolving the same `cas-ref` MUST return identical octets, and resolving the same symbolic `ref` MUST be snapshot-consistent for the duration of that boot.

### 4.3 Cycle Detection and Depth Bounds

- During a `boot` evaluation, the runtime MUST track the active delegation ancestry set $S$ containing the True Name $\text{id}(T)$ of every tape currently being booted on the call stack.
- On entry to evaluating any tape $T$ (whether via `#!` delegation or recursive `boot_W`), if $\text{id}(T) \in S$, `boot` MUST terminate immediately with `E_CYCLE`. Tracking by $\text{id}(T)$ catches direct cycles (`A -> A`), aliased cycles (`A -> B -> alias_of_A`), and `sub-boot` re-entry cycles, while permitting finite self-composition over distinct shrinking bodies (e.g., `#! profile\n#! profile\n...`).
- A World MUST enforce a finite maximum delegation depth $D_{\max} \ge 16$. If delegation nesting depth $d \ge D_{\max}$, `boot` MUST fail closed with `E_DEPTH`.

---

## 5. Operational Semantics

A top-level evaluation begins at $\langle T, P_0, R_0, \emptyset, 0, \mathcal{L}_W \rangle$ within World $W$.

### 5.1 Big-Step Inference Rules

**Rule `(E-FLOOR)` — Translucent Floor Exit:**

$$\frac{
  T \in \text{floor-tape}
  \qquad
  \text{id}(T) \notin S
  \qquad
  \text{FLOOR}_W(T,\; P,\; R,\; \text{boot}_{W, S \cup \{\text{id}(T)\}, d, \mathcal{L}}) \Downarrow v
}{
  \langle T,\; P,\; R,\; S,\; d,\; \mathcal{L} \rangle \Downarrow v
}$$

**Rule `(E-DELEGATE)` — Recursive Vertical Delegation:**

$$\frac{
  \begin{array}{c}
    T = \texttt{\#!}\; r\; [a]\; \backslash\text{n}\; b
    \qquad
    \text{id}(T) \notin S
    \qquad
    d < D_{\max}(\mathcal{L})
    \qquad
    R(r) = T_p
    \qquad
    \text{id}(T_p) \notin S \cup \{\text{id}(T)\}
    \\[4pt]
    \langle T_p,\; P,\; R,\; S \cup \{\text{id}(T)\},\; d + 1,\; \mathcal{L} \rangle \Downarrow M
    \qquad
    \text{apply}_W(M,\; b,\; a,\; P,\; R,\; \text{boot}_{W, S \cup \{\text{id}(T)\}, d + 1, \mathcal{L}}) \Downarrow v
  \end{array}
}{
  \langle T,\; P,\; R,\; S,\; d,\; \mathcal{L} \rangle \Downarrow v
}$$

**Rule `(E-SUB-BOOT)` — Attenuated Recursive Sub-Booting:**

When a Machine invokes its received $\text{boot}_{W, S, d, \mathcal{L}}(T_{\text{child}}, P', R', \mathcal{L}')$:

$$\frac{
  P' \preceq P
  \qquad
  \mathcal{L}' \preceq \mathcal{L}
  \qquad
  d < D_{\max}(\mathcal{L}')
  \qquad
  \text{id}(T_{\text{child}}) \notin S
  \qquad
  \langle T_{\text{child}},\; P',\; R',\; S,\; d + 1,\; \mathcal{L}' \rangle \Downarrow v
}{
  \text{boot}_{W, S, d, \mathcal{L}}(T_{\text{child}},\; P',\; R',\; \mathcal{L}') \Downarrow v
}$$

### 5.2 Semantic Properties

1. **Left-Associative Curried Composition:** For a chain $T_n \xrightarrow{\#!} T_{n-1} \xrightarrow{\#!} \dots \xrightarrow{\#!} T_1 \xrightarrow{\#!} T_0$ where $T_0$ is a `floor-tape`, evaluation proceeds strictly from the Floor upward, passing each hop's active $(P, R, \text{boot}_W)$ directly into $\text{apply}_W$ so a floor Machine $M_0$ remains pure and reusable across different pin sets.
2. **Non-Machine Rejection (`E_NOT_MACHINE`):** In `(E-DELEGATE)`, if $T_p$ evaluates to a value $M$ for which $\text{apply}_W$ is not defined in World $W$, `boot` MUST fail closed with `E_NOT_MACHINE`. (A top-level `floor-tape` evaluated via `(E-FLOOR)` MAY return any value, Machine or non-Machine.)
3. **Monotonic Attenuation ($P' \preceq P$ and $\mathcal{L}' \preceq \mathcal{L}$):**
   - **Pins ($P' \preceq P$):** Every capability reachable through $P'$ MUST be derived solely from capabilities already present in $P$ (via omission, wrapping/attenuating proxy, or purely virtual in-memory synthesis backed by zero host authority).
   - **Limits ($\mathcal{L}' \preceq \mathcal{L}$):** Resource bounds passed to `boot_W` are monotonically non-increasing: $D_{\max}(\mathcal{L}') = \min(D_{\max}(\mathcal{L}), D_{\max,\text{req}})$, and fuel/memory limits MUST NOT exceed the caller's remaining budget.
4. **Permitted Optimizations (Stage Collapse, AOT, and Pre-JIT — Fuel Soundness):**
   A conforming World MAY optimize execution by:
   - batching consecutive hops belonging to the same Machine family,
   - Ahead-of-Time (AOT) compiling delegated tongues to native bytecode / WebAssembly cached by True Name, or
   - dispatching a known True Name $\text{id}(T)$ to a pre-compiled native implementation ("Pre-JIT"),

   **if and only if** the optimized execution satisfies **observational equivalence on halting runs** (identical outputs, capability invocations, non-amplification, and error classes) and **fuel soundness** (still enforces finite resource ceilings failing closed with `E_FUEL` against non-termination, even if exact instruction step counts differ from an AST walker).

---

## 6. The Translucent Floor Contract

The `else` boundary of `SPELL/1` — rule `(E-FLOOR)` — is intentionally **translucent**: the specification declares exactly *where* its authority ends and *where* the host World's physical substrate begins.

### 6.1 World-Bound Physics (Not Undefined Behavior)

`SPELL/1` has **no undefined behavior**. Semantics are partitioned cleanly into two domains:

- **Spec-Defined Domain:** Everything in Sections 3, 4, 5, 7, and 8 (header syntax, octet preservation, True Name hashing, reserved `/c/`, cycle/depth enforcement, delegation order, capability non-amplification, and fail-closed error classes). Every conforming World MUST agree identically on this domain.
- **World-Bound Domain:** The behavior of $\text{FLOOR}_W$ and the concrete representation of Machines, values, octets, and pin protocols. Within a specific World $W$, this behavior is **completely defined** by the physical runtime and World Binding Profile of $W$.

### 6.2 Portability Boundary

- **Floor-Touching Tapes (`depth = 0`, no `#!`):** Inherently **world-bound**. Moving a `floor-tape` to a World with a different Floor substrate (e.g., from Shimu to LuaJIT or Rust/Wasm) requires porting or re-implementing that Floor adapter in the target World's native substrate.
- **Delegated Tapes (`depth >= 1`, starting with `#!`):** **World-independent** with respect to any pair of Worlds $W_1, W_2$ whose Floors provide observationally equivalent Machines for the referenced `ref` and compatible pin protocols. Changing the Floor substrate beneath a Machine adapter does not require altering a single octet of any tape stacked above it.

### 6.3 Requirements for a Conforming World Binding Profile

To claim conformance as a `SPELL/1` World, an implementation MUST accompany itself with a **World Binding Profile** specifying:

1. **Floor Substrate & Containment:** The exact language, bytecode, or binary format accepted by $\text{FLOOR}_W$, plus its isolation boundary (and any current limitations).
2. **Octet Representation:** How raw `Octet*` tapes and arbitrary binary `body` payloads (including `0x00` NUL and non-UTF-8 sequences) are represented without silent truncation or corruption.
3. **Machine Applicability:** Which values in $W$ satisfy $\text{apply}_W$ and how `(body, param, P, R, boot_W)` are delivered to $M$.
4. **Pin Protocol and Root Pin Set ($P_0$):** How a Machine invokes a port in $P$, what error is raised on an absent port (`E_NO_PIN`), and which pins exist in $P_0$.
5. **Resolver Policy ($R_0$):** How symbolic refs map to tapes, Level-1 `/c/<sha256>` support, and confinement boundaries.
6. **Resource Bounds ($\mathcal{L}_W$):** Concrete values of $D_{\max}$, $H_{\max}$, step/fuel budgets, and memory ceilings (`E_FUEL`).

---

## 7. Capability and Containment Model

`SPELL/1` enforces an object-capability (**OCap**) containment model across **every** layer, including `FLOOR_W`:

1. **No Ambient Authority (Floor and Delegated Alike):** A conforming World MUST NOT grant external side-effecting capabilities (filesystem, network, display, audio, system clock, compilers with host access, or OS processes) to any tape evaluated under `boot_W` — **including `floor-tape` evaluators** — except through explicit pins present in $P$ (and resolver lookups permitted by $R$).
2. **Capability Non-Amplification Invariant:** No Machine booted with $(P, R, \mathcal{L})$ may exercise or grant host authority not already reachable through $(P, R, \mathcal{L})$ (or through pure in-memory computation bounded by $\mathcal{L}$). Revoking a pin (e.g., removing `"cc"` or `"wasm"` via `dissoc`) MUST permanently deny that capability to the entire subtree below it.
3. **0-Authority Sealing:** Every conforming World MUST support invoking $\text{boot}_W(T, \emptyset, R)$. Under $P = \emptyset$, any attempt to invoke a missing pin MUST fail closed with `E_NO_PIN`. Note that $R$ itself carries read authority over its mounted store; **true zero-I/O sealing** requires $(P = \emptyset, R = \emptyset_R)$ (or a confined in-memory CAS resolver).
4. **Zero-Clock Tapes:** A Machine is NOT required to execute code from `body`. A Machine MAY treat `body` strictly as passive, inert data (e.g., static Markdown prose, CSV tables, configuration records) — executing **zero** instructions derived from `body` while still participating fully in `#!` delegation, True Name sealing, and World inspection.

---

## 8. Normative Error Taxonomy

A conforming World MUST fail closed on every condition below, reporting a distinguishable error corresponding to these canonical classes (and MUST NOT mask one canonical `E_*` error inside `E_FLOOR`):

| Error Class | Trigger Condition |
|---|---|
| `E_BAD_HEADER` | Tape starts with `0x23 0x21` (`#!`), but Line 0 is empty, malformed UTF-8, exceeds $H_{\max}$, contains forbidden control octets / mid-line `CR`, or uses a malformed `/c/...` reference. |
| `E_NOT_FOUND` | Resolver $R(r)$ cannot locate a tape for `ref` or rejected a path-traversal / confinement violation. |
| `E_INTEGRITY` | A `/c/<64-hex>` tape's computed `SHA-256(T)` does not match the requested hex digest (including targets resolved through an alias). |
| `E_CYCLE` | Active boot ancestry set $S$ already contains $\text{id}(T)$ or $\text{id}(T_p)$ (direct, aliased, or `sub-boot` re-entry cycle). |
| `E_DEPTH` | Delegation depth reaches or exceeds $D_{\max}$. |
| `E_NOT_MACHINE` | Resolved parent tape $T_p$ evaluated cleanly, but its result is not applicable via $\text{apply}_W$. |
| `E_NO_PIN` | A tape or Machine attempted to invoke a capability port absent from its pin environment $P$. |
| `E_FUEL` | Execution exceeded a World resource limit (instruction fuel, memory ceiling, or time budget). |
| `E_FLOOR` | A World-bound syntax, type, or runtime failure occurred inside $\text{FLOOR}_W$ or an executing Machine (when not already a more specific `E_*` class above). |

---

## 9. Conformance Levels and Normative Test Vectors

### 9.1 Conformance Levels

- **Level 0 (Core Bootloader):** Implements Sections 3, 4.2, 4.3, 5, 6, 7, and 8 (`E_BAD_HEADER`, `E_NOT_FOUND`, `E_CYCLE`, `E_DEPTH`, `E_NOT_MACHINE`, `E_NO_PIN`, `E_FUEL`, `E_FLOOR`), accompanied by a World Binding Profile.
- **Level 1 (Content-Addressed):** Satisfies Level 0 plus Section 4.1 (reserved `/c/` namespace, `/c/<64-hex>` SHA-256 verification, and fail-closed `E_INTEGRITY`).
- **Level 2 (Introspectable World):** Satisfies Level 1 plus records the full vertical + `sub-boot` provenance DAG $(r, \text{id}(T))$ for **host-side** observability (without requiring outer sandbox attenuators to leak their presence to untrusted guest tapes).

### 9.2 Mandatory Conformance Test Vectors

Every Level-0+ implementation MUST pass vectors `TV-01` through `TV-10`; Level-1+ implementations MUST additionally pass `TV-11` through `TV-14`. Octets are shown using C/hex escapes.

| ID | Input Tape Octets (`T`) | Expected Parsing / Outcome |
|---|---|---|
| `TV-01` | `""` (empty, 0 octets) | Classified as `floor-tape`; passed to `FLOOR_W`. |
| `TV-02` | `"#"` (1 octet, `0x23`) | Classified as `floor-tape`; passed to `FLOOR_W`. |
| `TV-03` | `"\xef\xbb\xbf#! m\nbody"` | UTF-8 BOM at offset 0: MUST be `floor-tape` (NOT delegated!). |
| `TV-04` | `"\x00asm\x01\x00\x00\x00"` and `"#! m\n\x00asm\x01\x00\x00\x00"` | Binary floor tape AND delegated binary body with `0x00` preserved verbatim (zero NUL truncation/crash). |
| `TV-05` | `"#!\nhello"` and `"#!   \r\nhello"` | Empty `ref`: MUST fail closed with `E_BAD_HEADER` (MUST NOT hit `FLOOR_W`). |
| `TV-06` | `"#! m\x00x\nbody"`, `"#! m\rx\nbody"`, `"#! m\x7f\nbody"` | Forbidden NUL / mid-line CR / DEL / C1 / bad UTF-8 in Line 0: MUST fail closed with `E_BAD_HEADER`. |
| `TV-07` | `"#!  m \t p1 p2  \r\nA\r\nB"` | Delegated: `ref = "m"`, `param = "p1 p2"`, `body = "A\r\nB"` (exact CRLF preserved inside `body`!). |
| `TV-08` | `"#! m"` (no trailing LF) | Delegated: `ref = "m"`, `param = ""`, `body = ""` (0 octets). |
| `TV-09` | `A = "#! B\n"`, `B = "#! A\n"`, aliased self-cycle, and `sub-boot` re-entry | MUST fail closed with `E_CYCLE`. |
| `TV-10` | Chain of length $D_{\max} + 1$, plus `sub-boot` attempting `d_max = 9999` | MUST fail closed with `E_DEPTH` (monotonic `d_max` enforcement). |
| `TV-11` | `T = "#! /c/<sha256(M)>\nx"` where `R` serves intact `M` | Level 1: SHA-256 verified; boots `M` and applies `(b="x", a="")`. |
| `TV-12` | `T = "#! /c/<sha256(M)>\nx"` (direct or via alias) with 1 flipped bit | Level 1: MUST fail closed with `E_INTEGRITY`; MUST NOT execute corrupted `M`. |
| `TV-13` | `T = "#! /c/ABCD...\nx"` (uppercase or non-64-hex `/c/...`) | Level 1: Reserved `/c/` namespace MUST fail closed with `E_BAD_HEADER`. |
| `TV-14` | `T = "#! /etc/passwd\n"` or `"#! ../escape\n"` on fs resolver | MUST fail closed with `E_NOT_FOUND` (strict root confinement). |

---

## 10. Non-Goals (Explicitly Out of Scope for `SPELL/1`)

The following concerns are deliberately excluded from `SPELL/1` so they remain replaceable either in Worlds or in userland `#!` tongues:

1. **No Mandatory Body Syntax:** `SPELL/1` does not prescribe Lisp, Forth, braces, S-expressions, Markdown, CSV, or binary bytecode inside `body`.
2. **No Mandatory Host Runtime:** `SPELL/1` does not prescribe Shimu, JavaScript, WebAssembly, LuaJIT, Rust, or POSIX.
3. **No Mandatory Pin Vocabulary:** Port names such as `"crt"`, `"surface"`, `"wasm"`, `"cc"`, `"clock"`, `"cas"`, `"net"`, `"proc"`, or `"chan"` belong to World profiles and userland driver spells, not to `SPELL/1`.
4. **No Global Naming Authority:** Symbolic refs (`arcade`, `md`) are World-local; global cross-world permanence belongs to content-addressed True Names (`/c/<sha256>`).
