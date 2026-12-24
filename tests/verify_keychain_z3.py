#!/usr/bin/env python3
"""Formal SMT (Z3) verification of native-keychain invariants and mandatory mutants."""

import sys
import z3


def prove_unsat(name: str, formula) -> None:
    s = z3.Solver()
    s.add(formula)
    s.set(timeout=60_000)
    res = s.check()
    if res != z3.unsat:
        print(f"[FAIL] {name}: expected UNSAT, got {res}: {s.model() if res == z3.sat else ''}", file=sys.stderr)
        sys.exit(1)
    print(f"  [UNSAT] {name}")


def prove_mutant_sat(name: str, formula) -> None:
    s = z3.Solver()
    s.add(formula)
    s.set(timeout=60_000)
    res = s.check()
    if res != z3.sat:
        print(f"[FAIL] mutant {name}: expected SAT counterexample, got {res}", file=sys.stderr)
        sys.exit(1)
    print(f"  [SAT  ] mutant caught: {name}")


def verify_base64_length_and_overflow() -> None:
    max_in = 64 * 1024 * 1024
    n = z3.BitVec("n", 64)
    in_bounds = z3.ULE(n, max_in)

    # Exact implementation formula: ((n + 2) / 3) * 4 in unsigned 64-bit arithmetic.
    n_plus_2 = n + 2
    out_len = z3.UDiv(n_plus_2, 3) * 4

    # 1. Zero 64-bit overflow and exact match against wide 72-bit mathematical ceiling*4.
    n_wide = z3.ZeroExt(8, n)
    expected_wide = z3.UDiv(n_wide + 2, 3) * 4
    prove_unsat(
        "base64_encode: 64-bit length formula has zero overflow and matches ceil(n/3)*4",
        z3.And(
            in_bounds,
            z3.Or(
                z3.ULT(n_plus_2, n),
                z3.ZeroExt(8, out_len) != expected_wide,
                z3.URem(out_len, 4) != 0,
            ),
        ),
    )

    # 2. Decode output length never underflows and recovers exact original length n.
    rem = z3.URem(n, 3)
    pad = z3.If(rem == 0, z3.BitVecVal(0, 64), z3.If(rem == 1, z3.BitVecVal(2, 64), z3.BitVecVal(1, 64)))
    dec_len = z3.UDiv(out_len, 4) * 3 - pad
    prove_unsat(
        "base64_decode: decoded length recovers exact n with zero underflow",
        z3.And(in_bounds, z3.Or(z3.ULT(z3.UDiv(out_len, 4) * 3, pad), dec_len != n)),
    )

    # Mutant: dropping kMaxBase64InputBytes allows 64-bit wraparound in (n + 2).
    prove_mutant_sat(
        "base64_encode without kMaxBase64InputBytes wraps n + 2",
        z3.ULT(n_plus_2, n),
    )


def verify_base64_quantum_bijection_and_canonicality() -> None:
    # 3-byte full quantum bijection.
    b0, b1, b2 = z3.BitVecs("b0 b1 b2", 8)
    v = (z3.ZeroExt(24, b0) << 16) | (z3.ZeroExt(24, b1) << 8) | z3.ZeroExt(24, b2)
    a = z3.Extract(5, 0, z3.LShR(v, 18))
    b = z3.Extract(5, 0, z3.LShR(v, 12))
    c = z3.Extract(5, 0, z3.LShR(v, 6))
    d = z3.Extract(5, 0, v)

    v_dec = (z3.ZeroExt(26, a) << 18) | (z3.ZeroExt(26, b) << 12) | (z3.ZeroExt(26, c) << 6) | z3.ZeroExt(26, d)
    r0 = z3.Extract(23, 16, v_dec)
    r1 = z3.Extract(15, 8, v_dec)
    r2 = z3.Extract(7, 0, v_dec)
    prove_unsat(
        "base64 3-byte quantum encode->decode is exact bijection",
        z3.Or(r0 != b0, r1 != b1, r2 != b2),
    )

    # 2-byte quantum (pad == 1) canonical uniqueness:
    # Two distinct 6-bit triples (a1,b1,c1) != (a2,b2,c2) satisfying canonical check (c & 3 == 0)
    # CANNOT decode to the same 2 bytes.
    a1, b1q, c1 = z3.BitVecs("a1 b1q c1", 6)
    a2, b2q, c2 = z3.BitVecs("a2 b2q c2", 6)
    v1 = (z3.ZeroExt(26, a1) << 18) | (z3.ZeroExt(26, b1q) << 12) | (z3.ZeroExt(26, c1) << 6)
    v2 = (z3.ZeroExt(26, a2) << 18) | (z3.ZeroExt(26, b2q) << 12) | (z3.ZeroExt(26, c2) << 6)
    same_2bytes = z3.And(z3.Extract(23, 16, v1) == z3.Extract(23, 16, v2),
                         z3.Extract(15, 8, v1) == z3.Extract(15, 8, v2))
    diff_triple = z3.Or(a1 != a2, b1q != b2q, c1 != c2)
    prove_unsat(
        "base64 pad=1 canonical check (c & 3 == 0) guarantees unique encoding (no malleability)",
        z3.And((c1 & 3) == 0, (c2 & 3) == 0, same_2bytes, diff_triple),
    )
    prove_mutant_sat(
        "base64 pad=1 without (c & 3 == 0) allows malleable encodings",
        z3.And(same_2bytes, diff_triple),
    )

    # 1-byte quantum (pad == 2) canonical uniqueness: (b & 0xF == 0).
    p1, q1 = z3.BitVecs("p1 q1", 6)
    p2, q2 = z3.BitVecs("p2 q2", 6)
    w1 = (z3.ZeroExt(26, p1) << 18) | (z3.ZeroExt(26, q1) << 12)
    w2 = (z3.ZeroExt(26, p2) << 18) | (z3.ZeroExt(26, q2) << 12)
    same_1byte = z3.Extract(23, 16, w1) == z3.Extract(23, 16, w2)
    diff_pair = z3.Or(p1 != p2, q1 != q2)
    prove_unsat(
        "base64 pad=2 canonical check (b & 0xF == 0) guarantees unique encoding (no malleability)",
        z3.And((q1 & 0xF) == 0, (q2 & 0xF) == 0, same_1byte, diff_pair),
    )
    prove_mutant_sat(
        "base64 pad=2 without (b & 0xF == 0) allows malleable encodings",
        z3.And(same_1byte, diff_pair),
    )


def verify_android_qkca_parser_bounds() -> None:
    # Model Java signed 32-bit int arithmetic in NativeKeychainLegacy.read:
    # record.length >= 8, remaining = record.length - 8,
    # guard: wrappedSize > 0 && wrappedSize <= remaining - 12 - 16
    rec_len = z3.BitVec("rec_len", 32)
    wrapped = z3.BitVec("wrapped", 32)
    pos = z3.BitVecVal(8, 32)
    remaining = rec_len - pos

    guard = z3.And(
        rec_len >= 8,
        wrapped > 0,
        wrapped <= remaining - 12 - 16,
    )
    iv_off = pos + wrapped
    ct_off = iv_off + 12
    ct_len = rec_len - ct_off

    # Safety: no signed 32-bit overflow, all slice offsets inside [0, rec_len], ct_len >= 16 (GCM tag).
    prove_unsat(
        "Android QKCA parser guard guarantees in-bounds RSA/IV/GCM slices with zero int32 overflow",
        z3.And(
            guard,
            z3.Or(
                iv_off < pos,
                ct_off < iv_off,
                ct_off > rec_len,
                ct_len < 16,
            ),
        ),
    )

    # Mutant: checking wrapped + 28 <= remaining instead of wrapped <= remaining - 28 overflows signed int32!
    bad_guard = z3.And(rec_len >= 8, wrapped > 0, wrapped + 28 <= remaining)
    prove_mutant_sat(
        "Android QKCA naive guard (wrapped + 28 <= remaining) overflows signed int32",
        z3.And(bad_guard, ct_off > rec_len),
    )


def main() -> None:
    print("Running native-keychain Z3 formal proofs...")
    verify_base64_length_and_overflow()
    verify_base64_quantum_bijection_and_canonicality()
    verify_android_qkca_parser_bounds()
    print("[PASS] All Z3 proofs UNSAT and all mutants SAT!")


if __name__ == "__main__":
    main()
