# `spell` Specifications

This directory holds normative specifications — separate from philosophical essays, design logs, and laboratory experiments in [`docs/`](../docs/INDEX.md) and [`lab/`](../lab/).

## Core Specification

- [**`SPELL-1.md`**](SPELL-1.md) — **The Spell Language and Machine Specification, Version 1 (`SPELL/1`).** Normative ABNF syntax, recursive `#!` operational semantics, the Translucent Floor contract, OCap pin containment, error taxonomy, and core conformance vectors (`TV-01`..`TV-14`; extended Shimu security vectors `TV-15`..`TV-17` live in `spec/conformance_test.shimu`). Substrate-independent.

## World Binding Profiles

`SPELL/1` becomes physically executable only when bound to a concrete World:

- [**`worlds/SHIMU-1.md`**](worlds/SHIMU-1.md) — **`Shimu-World/1`**: Reference World binding onto Shimu (`shimu-native`, `shimu.wasm`, and `01_engine.js`), including honest conformance deltas against the current [`ext/spell/boot.shimu`](../ext/spell/boot.shimu) prototype.

## Versioning Policy

Specifications are immutable once numbered; breaking revisions create a new numbered document (`SPELL-2.md`, ..., `SPELL-500000.md`) so prior specs and World bindings remain permanently referenceable.
