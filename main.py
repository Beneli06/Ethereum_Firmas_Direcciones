"""Demo paso a paso: cuenta Ethereum, transacción EIP-1559, ataques, benchmark y auditoría Sepolia."""

from __future__ import annotations

import argparse
import timeit
from typing import Callable, List, TypeVar

import eth_keys
from eth_account import Account

from src.account import (
    EthereumAccount,
    compare_keccak_vs_sha3,
    generate_private_key,
    keccak256,
)
from src.attacks import run_attacks_demo
from src.keccak import keccak256_pure, sha3_256_pure
from src.secp256k1 import HALF_N
from src.sepolia_rpc import audit_latest_sepolia_block, format_audit_report
from src.transaction import (
    EIP1559Transaction,
    recover_sender,
    sign_transaction,
    verify_transaction,
)


def _banner(title: str) -> None:
    line = "=" * 86
    print(f"\n{line}\n{title}\n{line}")


def _check_mark(ok: bool) -> str:
    return "COINCIDE" if ok else "DIFIERE"


def _get_lib_raw_tx(lib_signed: object) -> bytes:
    raw = getattr(lib_signed, "raw_transaction", None)
    if raw is None:
        raw = getattr(lib_signed, "rawTransaction")
    return bytes(raw)


def _get_eth_keys_backend_name() -> str:
    return type(eth_keys.keys.backend).__name__


T = TypeVar("T")


def _bench_min_ms(fn: Callable[[], T], *, repeats: int = 5) -> tuple[float, T]:
    """Ejecuta fn varias veces con timeit.repeat y devuelve (mínimo_en_ms, último_resultado)."""
    last_result: List[T] = []

    def _wrapped() -> None:
        last_result.clear()
        last_result.append(fn())

    timings = timeit.repeat(_wrapped, repeat=repeats, number=1)
    return min(timings) * 1000.0, last_result[0]


def run_demo(*, run_sepolia: bool = False) -> None:
    # ------------------------------------------------------------------
    # PASO 1: Generación de cuenta (secp256k1 + Keccak-256 + EIP-55)
    # ------------------------------------------------------------------
    _banner("PASO 1 — Generación de cuenta Ethereum (secp256k1 + Keccak-256 + EIP-55)")

    our_account = EthereumAccount.generate()
    lib_account = Account.from_key(our_account.private_key)

    keccak_hex, sha3_hex = compare_keccak_vs_sha3(our_account.public_key)
    pure_keccak_hex = keccak256_pure(our_account.public_key).hex()
    pure_sha3_hex = sha3_256_pure(our_account.public_key).hex()

    print(f"Clave privada (32B)          : {our_account.private_key_hex}")
    print(
        f"Clave pública Q (64B)        : {our_account.public_key_hex[:42]}..."
        f"{our_account.public_key_hex[-16:]}"
    )
    print(f"Keccak-256 (pycryptodome)    : 0x{keccak_hex}")
    print(f"Keccak-256 (Python propio)   : 0x{pure_keccak_hex}  [{_check_mark(pure_keccak_hex == keccak_hex)}]")
    print(f"SHA3-256   (hashlib NIST)    : 0x{sha3_hex}")
    print(f"SHA3-256   (Python propio)   : 0x{pure_sha3_hex}  [{_check_mark(pure_sha3_hex == sha3_hex)}]")
    print(f"  -> Keccak != SHA3-256      : {'SÍ (dominio 0x01 vs 0x06)' if keccak_hex != sha3_hex else 'NO'}")
    print(f"Dirección propia (EIP-55)    : {our_account.address}")
    print(f"Dirección eth-account        : {lib_account.address}")
    print(f"Comparación dirección        : [{_check_mark(our_account.address == lib_account.address)}]")

    # ------------------------------------------------------------------
    # PASO 2: Construcción RLP y firmado EIP-1559 (RFC 6979 + EIP-2)
    # ------------------------------------------------------------------
    _banner("PASO 2 — Construcción RLP y firma de transacción EIP-1559 (Tipo 2)")

    recipient = EthereumAccount.generate().address
    tx = EIP1559Transaction(
        chain_id=11155111,  # Red de pruebas Sepolia
        nonce=0,
        max_priority_fee_per_gas=1_500_000_000,  # 1.5 Gwei
        max_fee_per_gas=30_000_000_000,  # 30 Gwei
        gas=21_000,
        to=recipient,
        value=10_000_000_000_000_000,  # 0.01 ETH en wei
        data=b"",
    )

    unsigned_payload = tx.encode_unsigned()
    sighash = tx.signing_hash()
    our_signed = sign_transaction(tx, our_account.private_key)
    lib_signed = Account.sign_transaction(tx.to_eth_account_dict(), our_account.private_key)

    lib_raw_tx = _get_lib_raw_tx(lib_signed)
    lib_tx_hash = bytes(lib_signed.hash)

    print(f"Chain ID                     : {tx.chain_id} (Sepolia)")
    print(f"Destinatario (to)            : {tx.to}")
    print(f"Valor                        : {tx.value} wei (0.01 ETH)")
    print(f"Payload sin firmar (RLP)     : 0x{unsigned_payload.hex()}")
    print(f"Sighash Keccak-256           : 0x{sighash.hex()}")
    print(
        f"  v (y_parity)               : {our_signed.v}   vs eth-account: {lib_signed.v}   "
        f"[{_check_mark(our_signed.v == lib_signed.v)}]"
    )
    print(f"  r                          : {hex(our_signed.r)}")
    print(
        f"  s (low-s EIP-2 <= N//2)    : {hex(our_signed.s)} "
        f"(cumple EIP-2: {our_signed.s <= HALF_N})"
    )
    print(f"  Comparación (r, s)         : [{_check_mark(our_signed.r == lib_signed.r and our_signed.s == lib_signed.s)}]")
    print(f"Raw TX propio                : {our_signed.raw_transaction_hex[:66]}...")
    print(f"Comparación raw_tx           : [{_check_mark(our_signed.raw_transaction == lib_raw_tx)}]")
    print(f"TX Hash propio               : {our_signed.tx_hash_hex}")
    print(f"TX Hash eth-account          : 0x{lib_tx_hash.hex()}")
    print(f"Comparación tx_hash          : [{_check_mark(our_signed.tx_hash == lib_tx_hash)}]")

    # ------------------------------------------------------------------
    # PASO 3: Verificación ECDSA directa + ecrecover (sin campo 'from')
    # ------------------------------------------------------------------
    _banner("PASO 3 — Verificación ECDSA y recuperación de remitente (ecrecover)")

    is_valid, recovered_ours = verify_transaction(
        our_signed.raw_transaction,
        expected_sender=our_account.address,
    )
    recovered_direct = recover_sender(our_signed.raw_transaction)
    recovered_lib = Account.recover_transaction(our_signed.raw_transaction)

    print(f"Verificación ecdsa_verify    : {'VÁLIDA' if is_valid else 'INVÁLIDA'}")
    print(f"Remitente original           : {our_account.address}")
    print(f"Remitente ecrecover propio   : {recovered_direct}")
    print(f"Remitente eth-account        : {recovered_lib}")
    print(
        f"Comparación ecrecover        : "
        f"[{_check_mark(recovered_ours == recovered_direct == recovered_lib == our_account.address)}]"
    )

    tampered = bytearray(our_signed.raw_transaction)
    tampered[-1] ^= 0x01
    tampered_valid, tampered_sender = verify_transaction(
        bytes(tampered),
        expected_sender=our_account.address,
    )
    print(
        f"Prueba de alteración (1B)    : válida para remitente original = {tampered_valid} "
        f"(recuperado: {tampered_sender})"
    )

    # ------------------------------------------------------------------
    # PASO 4: Demostración de ataques clásicos (nonce repetido + EIP-2)
    # ------------------------------------------------------------------
    run_attacks_demo()

    # ------------------------------------------------------------------
    # PASO 5: Benchmark de 3 columnas (Afín vs Jacobiano vs eth-account)
    # ------------------------------------------------------------------
    backend_name = _get_eth_keys_backend_name()
    _banner(f"PASO 5 — Benchmark comparativo (Afín vs Jacobiano vs eth-account [{backend_name}])")

    iterations = 15
    repeats = 5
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

    # 5A. Derivación de cuentas (mínimo de `repeats` repeticiones con timeit)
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

    # 5B. Firma EIP-1559 + RLP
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

    # 5C. Recuperación (ecrecover)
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

    # 5D. Benchmark Keccak-256 propio (Python) vs pycryptodome (C) para 64 B y 300 B
    hash_iters = 100
    print(f"\nHashing Keccak-256 (mínimo de {repeats} repeticiones, {hash_iters} hashes por corrida):")
    for label, sample_bytes in (
        ("64 B (1 bloque, clave pública)", our_account.public_key),
        ("300 B (3 bloques, tx con data)", our_account.public_key * 4 + b"\xab" * 44),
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

    # ------------------------------------------------------------------
    # PASO 6 (opcional): Auditoría forense en vivo de un bloque Sepolia
    # ------------------------------------------------------------------
    if run_sepolia:
        print()
        report = audit_latest_sepolia_block(max_txs=5)
        print(format_audit_report(report))
    else:
        print("\nTip: ejecuta `python3 main.py --sepolia` (o `python3 -m src.sepolia_rpc`) para auditar un bloque real de Sepolia.\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Demo criptográfica de Ethereum (Variante A).")
    parser.add_argument(
        "--sepolia",
        action="store_true",
        help="Incluye auditoría forense en vivo de un bloque real de Sepolia (requiere red).",
    )
    args = parser.parse_args()
    run_demo(run_sepolia=args.sepolia)
