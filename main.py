"""Demo paso a paso: cuenta Ethereum, transacción EIP-1559, verificación y comparación con eth-account."""

from __future__ import annotations

import time
from typing import List

from eth_account import Account

from src.account import (
    EthereumAccount,
    compare_keccak_vs_sha3,
    generate_private_key,
)
from src.secp256k1 import HALF_N
from src.transaction import (
    EIP1559Transaction,
    recover_sender,
    sign_transaction,
    verify_transaction,
)


def _banner(title: str) -> None:
    line = "=" * 78
    print(f"\n{line}\n{title}\n{line}")


def _check_mark(ok: bool) -> str:
    return "COINCIDE" if ok else "DIFIERE"


def _get_lib_raw_tx(lib_signed: object) -> bytes:
    raw = getattr(lib_signed, "raw_transaction", None)
    if raw is None:
        raw = getattr(lib_signed, "rawTransaction")
    return bytes(raw)


def run_demo() -> None:
    # ------------------------------------------------------------------
    # PASO 1: Generación de cuenta (secp256k1 + Keccak-256 + EIP-55)
    # ------------------------------------------------------------------
    _banner("PASO 1 — Generación de cuenta Ethereum (secp256k1 + Keccak-256 + EIP-55)")

    our_account = EthereumAccount.generate()
    lib_account = Account.from_key(our_account.private_key)

    keccak_hex, sha3_hex = compare_keccak_vs_sha3(our_account.public_key)

    print(f"Clave privada (32B)        : {our_account.private_key_hex}")
    print(f"Clave pública Q (64B)      : {our_account.public_key_hex[:42]}...{our_account.public_key_hex[-16:]}")
    print(f"Keccak-256(Q)  [Ethereum]  : 0x{keccak_hex}")
    print(f"SHA3-256(Q)    [NIST]      : 0x{sha3_hex}")
    print(f"  -> ¿Son distintos?       : {'SÍ (padding 0x01 vs 0x06)' if keccak_hex != sha3_hex else 'NO'}")
    print(f"Dirección propia (EIP-55)  : {our_account.address}")
    print(f"Dirección eth-account      : {lib_account.address}")
    print(f"Comparación dirección      : [{_check_mark(our_account.address == lib_account.address)}]")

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

    print(f"Chain ID                   : {tx.chain_id} (Sepolia)")
    print(f"Destinatario (to)          : {tx.to}")
    print(f"Valor                      : {tx.value} wei (0.01 ETH)")
    print(f"Payload sin firmar (RLP)   : 0x{unsigned_payload.hex()}")
    print(f"Sighash Keccak-256         : 0x{sighash.hex()}")
    print(f"Firma propia (v, r, s)     :")
    print(f"  v (y_parity)             : {our_signed.v}   vs eth-account: {lib_signed.v}   [{_check_mark(our_signed.v == lib_signed.v)}]")
    print(f"  r                        : {hex(our_signed.r)}")
    print(f"  s (low-s EIP-2 <= N//2)  : {hex(our_signed.s)} (cumple EIP-2: {our_signed.s <= HALF_N})")
    print(f"  Comparación r            : [{_check_mark(our_signed.r == lib_signed.r)}]")
    print(f"  Comparación s            : [{_check_mark(our_signed.s == lib_signed.s)}]")
    print(f"Raw TX propio              : {our_signed.raw_transaction_hex[:66]}...")
    print(f"Comparación raw_tx         : [{_check_mark(our_signed.raw_transaction == lib_raw_tx)}]")
    print(f"TX Hash propio             : {our_signed.tx_hash_hex}")
    print(f"TX Hash eth-account        : 0x{lib_tx_hash.hex()}")
    print(f"Comparación tx_hash        : [{_check_mark(our_signed.tx_hash == lib_tx_hash)}]")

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

    print(f"Verificación ecdsa_verify  : {'VÁLIDA' if is_valid else 'INVÁLIDA'}")
    print(f"Remitente original         : {our_account.address}")
    print(f"Remitente ecrecover propio : {recovered_direct}")
    print(f"Remitente eth-account      : {recovered_lib}")
    print(
        f"Comparación ecrecover      : "
        f"[{_check_mark(recovered_ours == recovered_direct == recovered_lib == our_account.address)}]"
    )

    # Demostración de integridad: alterar 1 byte del payload invalida la identidad del remitente
    tampered = bytearray(our_signed.raw_transaction)
    tampered[-1] ^= 0x01
    tampered_valid, tampered_sender = verify_transaction(
        bytes(tampered),
        expected_sender=our_account.address,
    )
    print(
        f"Prueba de alteración (1B)  : válida para remitente original = {tampered_valid} "
        f"(recuperado: {tampered_sender})"
    )

    # ------------------------------------------------------------------
    # PASO 4: Tabla comparativa y benchmark (Python puro vs eth-account)
    # ------------------------------------------------------------------
    _banner("PASO 4 — Benchmark comparativo (Python puro vs eth-account)")

    iterations = 15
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

    # Benchmark derivación de cuentas
    t0 = time.perf_counter()
    our_addrs = [EthereumAccount.from_private_key(k).address for k in keys]
    our_acc_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    lib_addrs = [Account.from_key(k).address for k in keys]
    lib_acc_ms = (time.perf_counter() - t0) * 1000

    # Benchmark firmado EIP-1559
    t0 = time.perf_counter()
    our_sigs = [sign_transaction(t, k) for t, k in zip(sample_txs, keys)]
    our_sign_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    lib_sigs = [
        Account.sign_transaction(t.to_eth_account_dict(), k)
        for t, k in zip(sample_txs, keys)
    ]
    lib_sign_ms = (time.perf_counter() - t0) * 1000

    # Benchmark ecrecover
    raw_txs = [s.raw_transaction for s in our_sigs]
    t0 = time.perf_counter()
    our_rec = [recover_sender(r) for r in raw_txs]
    our_rec_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    lib_rec = [Account.recover_transaction(r) for r in raw_txs]
    lib_rec_ms = (time.perf_counter() - t0) * 1000

    acc_match = all(a == b for a, b in zip(our_addrs, lib_addrs))
    sign_match = all(
        o.raw_transaction == _get_lib_raw_tx(l) and o.tx_hash == bytes(l.hash)
        for o, l in zip(our_sigs, lib_sigs)
    )
    rec_match = all(a == b == c for a, b, c in zip(our_rec, lib_rec, our_addrs))

    print(f"Iteraciones: {iterations} cuentas y {iterations} transacciones EIP-1559\n")
    print(f"{'Operación':<26} | {'Python puro':>12} | {'eth-account':>12} | {'Ratio':>8} | {'Bit a bit':>10}")
    print("-" * 78)
    print(
        f"{'Derivación de cuenta':<26} | {our_acc_ms:>9.2f} ms | {lib_acc_ms:>9.2f} ms | "
        f"{our_acc_ms / max(lib_acc_ms, 1e-6):>7.1f}x | {_check_mark(acc_match):>10}"
    )
    print(
        f"{'Firma EIP-1559 + RLP':<26} | {our_sign_ms:>9.2f} ms | {lib_sign_ms:>9.2f} ms | "
        f"{our_sign_ms / max(lib_sign_ms, 1e-6):>7.1f}x | {_check_mark(sign_match):>10}"
    )
    print(
        f"{'Recuperación (ecrecover)':<26} | {our_rec_ms:>9.2f} ms | {lib_rec_ms:>9.2f} ms | "
        f"{our_rec_ms / max(lib_rec_ms, 1e-6):>7.1f}x | {_check_mark(rec_match):>10}"
    )
    print()


if __name__ == "__main__":
    run_demo()
