"""Benchmark reproducible con timeit.repeat: Afín vs. Jacobiano vs. eth-account y Keccak-256."""

from __future__ import annotations

import argparse
import timeit
from typing import Callable, List, Tuple, TypeVar

import eth_keys
from eth_account import Account

from src.account import EthereumAccount, generate_private_key, keccak256
from src.keccak import keccak256_pure
from src.transaction import EIP1559Transaction, recover_sender, sign_transaction

T = TypeVar("T")


def _check_mark(ok: bool) -> str:
    return "COINCIDE" if ok else "DIFIERE"


def _get_lib_raw_tx(lib_signed: object) -> bytes:
    raw = getattr(lib_signed, "raw_transaction", None)
    if raw is None:
        raw = getattr(lib_signed, "rawTransaction")
    return bytes(raw)


def _bench_min_ms(fn: Callable[[], T], *, repeats: int = 5) -> Tuple[float, T]:
    """Ejecuta fn varias veces con timeit.repeat y devuelve (mínimo_en_ms, último_resultado)."""
    last_result: List[T] = []

    def _wrapped() -> None:
        last_result.clear()
        last_result.append(fn())

    timings = timeit.repeat(_wrapped, repeat=repeats, number=1)
    return min(timings) * 1000.0, last_result[0]


def run_benchmark(*, iterations: int = 15, repeats: int = 5, hash_iters: int = 100) -> None:
    backend_name = type(eth_keys.keys.backend).__name__
    line = "=" * 86
    print(f"\n{line}")
    print(f"BENCHMARK COMPARATIVO — Afín vs. Jacobiano vs. eth-account [{backend_name}]")
    print(line)

    recipient = EthereumAccount.generate().address
    keys: List[bytes] = [generate_private_key() for _ in range(iterations)]
    sample_txs = [
        EIP1559Transaction(
            chain_id=11155111,
            nonce=i,
            max_priority_fee_per_gas=1_000_000_000,
            max_fee_per_gas=20_000_000_000,
            gas=21_000,
            to=recipient,
            value=10**15 * (i + 1),
        )
        for i in range(iterations)
    ]

    # 1. Derivación de cuentas
    aff_acc_ms, aff_addrs = _bench_min_ms(
        lambda: [EthereumAccount.from_private_key(k, use_jacobian=False).address for k in keys],
        repeats=repeats,
    )
    jac_acc_ms, jac_addrs = _bench_min_ms(
        lambda: [EthereumAccount.from_private_key(k, use_jacobian=True).address for k in keys],
        repeats=repeats,
    )
    lib_acc_ms, lib_addrs = _bench_min_ms(
        lambda: [Account.from_key(k).address for k in keys],
        repeats=repeats,
    )

    # 2. Firma EIP-1559 + RLP
    aff_sign_ms, aff_sigs = _bench_min_ms(
        lambda: [sign_transaction(t, k, use_jacobian=False) for t, k in zip(sample_txs, keys)],
        repeats=repeats,
    )
    jac_sign_ms, jac_sigs = _bench_min_ms(
        lambda: [sign_transaction(t, k, use_jacobian=True) for t, k in zip(sample_txs, keys)],
        repeats=repeats,
    )
    lib_sign_ms, lib_sigs = _bench_min_ms(
        lambda: [
            Account.sign_transaction(t.to_eth_account_dict(), k)
            for t, k in zip(sample_txs, keys)
        ],
        repeats=repeats,
    )

    # 3. Recuperación de remitente (ecrecover)
    raw_txs = [s.raw_transaction for s in jac_sigs]

    aff_rec_ms, aff_rec = _bench_min_ms(
        lambda: [recover_sender(r, use_jacobian=False) for r in raw_txs],
        repeats=repeats,
    )
    jac_rec_ms, jac_rec = _bench_min_ms(
        lambda: [recover_sender(r, use_jacobian=True) for r in raw_txs],
        repeats=repeats,
    )
    lib_rec_ms, lib_rec = _bench_min_ms(
        lambda: [Account.recover_transaction(r) for r in raw_txs],
        repeats=repeats,
    )

    acc_match = all(a == b == c for a, b, c in zip(aff_addrs, jac_addrs, lib_addrs))
    sign_match = all(
        a.raw_transaction == j.raw_transaction == _get_lib_raw_tx(l)
        and a.tx_hash == j.tx_hash == bytes(l.hash)
        for a, j, l in zip(aff_sigs, jac_sigs, lib_sigs)
    )
    rec_match = all(a == j == l == orig for a, j, l, orig in zip(aff_rec, jac_rec, lib_rec, jac_addrs))

    print(
        f"Muestra: {iterations} cuentas y {iterations} transacciones EIP-1559 "
        f"(mínimo de {repeats} repeticiones con timeit)"
    )
    print(f"Backend activo de eth-account (eth-keys): {backend_name}\n")
    print(
        f"{'Operación':<22} | {'Py Afín':>10} | {'Py Jacob.':>10} | "
        f"{'eth-acct':>10} | {'Afín/Jac':>8} | {'Bit a bit':>9}"
    )
    print("-" * 86)
    print(
        f"{'Derivación de cuenta':<22} | {aff_acc_ms:>7.2f} ms | {jac_acc_ms:>7.2f} ms | "
        f"{lib_acc_ms:>7.2f} ms | {aff_acc_ms / max(jac_acc_ms, 1e-6):>7.2f}x | {_check_mark(acc_match):>9}"
    )
    print(
        f"{'Firma EIP-1559 + RLP':<22} | {aff_sign_ms:>7.2f} ms | {jac_sign_ms:>7.2f} ms | "
        f"{lib_sign_ms:>7.2f} ms | {aff_sign_ms / max(jac_sign_ms, 1e-6):>7.2f}x | {_check_mark(sign_match):>9}"
    )
    print(
        f"{'Recuperación ecrecover':<22} | {aff_rec_ms:>7.2f} ms | {jac_rec_ms:>7.2f} ms | "
        f"{lib_rec_ms:>7.2f} ms | {aff_rec_ms / max(jac_rec_ms, 1e-6):>7.2f}x | {_check_mark(rec_match):>9}"
    )

    # 4. Hashing Keccak-256 propio (Python) vs. pycryptodome (C)
    sample_pub = EthereumAccount.from_private_key(keys[0], use_jacobian=True).public_key
    print(f"\nHashing Keccak-256 (mínimo de {repeats} repeticiones, {hash_iters} hashes por corrida):")
    for label, sample_bytes in (
        ("64 B (1 bloque, clave pública)", sample_pub),
        ("300 B (3 bloques, tx con data)", sample_pub * 4 + b"\xab" * 44),
    ):
        pure_k_ms, pure_dig = _bench_min_ms(
            lambda b=sample_bytes: [keccak256_pure(b) for _ in range(hash_iters)][-1],
            repeats=repeats,
        )
        c_k_ms, c_dig = _bench_min_ms(
            lambda b=sample_bytes: [keccak256(b) for _ in range(hash_iters)][-1],
            repeats=repeats,
        )
        per_hash_pure = pure_k_ms / hash_iters
        print(
            f"  {label:<31}: propio={pure_k_ms:>6.2f} ms ({per_hash_pure:.2f} ms/hash) | "
            f"pycryptodome={c_k_ms:>5.2f} ms | Ratio={pure_k_ms / max(c_k_ms, 1e-6):>5.1f}x | "
            f"[{_check_mark(pure_dig == c_dig)}]"
        )
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Benchmark reproducible de secp256k1 (Afín vs. Jacobiano vs. eth-account) y Keccak-256."
    )
    parser.add_argument("--iterations", type=int, default=15, help="Número de cuentas y txs por corrida.")
    parser.add_argument("--repeats", type=int, default=5, help="Repeticiones de timeit (se reporta el mínimo).")
    parser.add_argument("--hash-iters", type=int, default=100, help="Hashes Keccak-256 por corrida.")
    args = parser.parse_args()
    run_benchmark(iterations=args.iterations, repeats=args.repeats, hash_iters=args.hash_iters)
