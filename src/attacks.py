"""Demostraciones educativas de ataques clásicos sobre ECDSA y sus defensas en Ethereum.

1. Recuperación total de la clave privada por reutilización del nonce k:
   Si se firman dos mensajes distintos (z1 != z2) con el mismo nonce k (por tanto r1 == r2):
       s1 = k^-1 * (z1 + r * d) mod N
       s2 = k^-1 * (z2 + r * d) mod N
   Entonces:
       k = (z1 - z2) * (s1 - s2)^-1 mod N
       d = r^-1 * (s1 * k - z1) mod N
   Defensa: RFC 6979 deriva k determinísticamente a partir de (d, z) con HMAC-SHA256.

2. Maleabilidad de firmas ECDSA (r, N - s) y bloqueo por EIP-2:
   Toda firma válida (v, r, s) tiene una firma gemela (v ^ 1, r, N - s) correspondiente al
   punto opuesto -R = (Rx, -Ry mod p) que satisface la ecuación ECDSA clásica sin conocer d.
   En Ethereum esto permitiría alterar el tx_hash de una transacción en tránsito.
   Defensa: EIP-2 exige s <= N // 2 (low-s), dejando una única firma canónica por mensaje.
"""

from __future__ import annotations

import secrets
from typing import Optional, Tuple

from src.account import EthereumAccount, keccak256, public_key_point_to_address
from src.rlp import rlp_encode
from src.secp256k1 import (
    G,
    HALF_N,
    N,
    ecdsa_sign,
    ecdsa_verify,
    ecrecover,
    scalar_mult_jacobian,
)
from src.transaction import (
    EIP1559_PREFIX,
    EIP1559Transaction,
    SignedEIP1559Transaction,
    sign_transaction,
    verify_transaction,
)


def ecdsa_sign_with_fixed_nonce(
    msg_hash: bytes,
    private_key_int: int,
    k: int,
    *,
    normalize_low_s: bool = True,
) -> Tuple[int, int, int]:
    """Firma ECDSA con un nonce k explícito (SOLO para simular el fallo de reutilización de k)."""
    if len(msg_hash) != 32:
        raise ValueError("El hash del mensaje debe tener 32 bytes.")
    if not (1 <= private_key_int < N):
        raise ValueError("La clave privada debe cumplir 1 <= d < N.")
    if not (1 <= k < N):
        raise ValueError("El nonce k debe cumplir 1 <= k < N.")

    r_point = scalar_mult_jacobian(k, G)
    if r_point is None:
        raise ValueError("Nonce k inválido (R = O).")

    rx, ry = r_point
    r = rx % N
    if r == 0:
        raise ValueError("Nonce k inválido (r == 0).")

    z = int.from_bytes(msg_hash, "big")
    s = (pow(k, -1, N) * (z + r * private_key_int)) % N
    if s == 0:
        raise ValueError("Nonce k inválido (s == 0).")

    v = ry & 1
    if normalize_low_s and s > HALF_N:
        s = N - s
        v ^= 1

    return (v, r, s)


def recover_private_key_from_reused_nonce(
    msg_hash_1: bytes,
    sig_1: Tuple[int, int, int],
    msg_hash_2: bytes,
    sig_2: Tuple[int, int, int],
    expected_public_key: Optional[Tuple[int, int]] = None,
) -> Tuple[int, int]:
    """Recupera (clave_privada_d, nonce_k) a partir de dos firmas con el mismo r (mismo k).

    Funciona incluso si alguna de las firmas fue normalizada con EIP-2 (low-s), probando
    los dos signos relativos posibles (+s2 y -s2 mod N).
    """
    if len(msg_hash_1) != 32 or len(msg_hash_2) != 32:
        raise ValueError("Ambos hashes de mensaje deben medir 32 bytes.")
    if msg_hash_1 == msg_hash_2:
        raise ValueError("Se requieren dos hashes de mensaje distintos (z1 != z2).")

    _, r1, s1 = sig_1
    _, r2, s2 = sig_2
    if r1 != r2:
        raise ValueError("Las firmas no comparten la coordenada r; no provienen del mismo nonce k.")

    z1 = int.from_bytes(msg_hash_1, "big")
    z2 = int.from_bytes(msg_hash_2, "big")
    r_inv = pow(r1, -1, N)

    # Si hubo normalización EIP-2 en exactamente una de las dos firmas, su signo efectivo se invirtió.
    for s2_signed in (s2, (-s2) % N):
        diff_s = (s1 - s2_signed) % N
        if diff_s == 0:
            continue

        k_cand = ((z1 - z2) * pow(diff_s, -1, N)) % N
        if k_cand == 0:
            continue

        d_cand = (r_inv * (s1 * k_cand - z1)) % N
        if not (1 <= d_cand < N):
            continue

        q_cand = scalar_mult_jacobian(d_cand, G)
        if q_cand is None:
            continue
        if expected_public_key is not None and q_cand != expected_public_key:
            continue

        # Verificar que d_cand genera una clave pública que valida ambas firmas
        if ecdsa_verify(msg_hash_1, r1, s1, q_cand, enforce_low_s=False, use_jacobian=True) and (
            ecdsa_verify(msg_hash_2, r2, s2, q_cand, enforce_low_s=False, use_jacobian=True)
        ):
            # Normalizar k_cand a su signo consistente con R = k * G
            r_check = scalar_mult_jacobian(k_cand, G)
            if r_check is not None and (r_check[0] % N) == r1:
                return d_cand, k_cand
            return d_cand, (N - k_cand) % N

    raise ValueError("No se pudo recuperar la clave privada a partir de las firmas suministradas.")


def malleate_signature(v: int, r: int, s: int) -> Tuple[int, int, int]:
    """Construye la firma maleada (v ^ 1, r, N - s) sin conocer la clave privada."""
    if v not in (0, 1):
        raise ValueError("Se esperaba y_parity v en {0, 1}.")
    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("r y s deben estar en [1, N - 1].")
    return (v ^ 1, r, N - s)


def malleate_eip1559_transaction(signed_tx: SignedEIP1559Transaction) -> bytes:
    """Genera un raw_transaction EIP-1559 maleado (s' = N - s, v' = v ^ 1) con distinto tx_hash."""
    v_mal, r_mal, s_mal = malleate_signature(signed_tx.v, signed_tx.r, signed_tx.s)
    return EIP1559_PREFIX + rlp_encode(signed_tx.transaction.to_rlp_list() + [v_mal, r_mal, s_mal])


def run_attacks_demo() -> None:
    """Ejecuta en consola ambas demostraciones criptográficas de ataque y mitigación."""
    line = "=" * 78
    print(f"\n{line}\nATAQUE 1 — Recuperación de clave privada por reutilización del nonce k\n{line}")

    victim = EthereumAccount.generate()
    d_real = int.from_bytes(victim.private_key, "big")
    reused_k = secrets.randbelow(N - 1) + 1

    h1 = keccak256(b"Transferir 1 ETH a Alice")
    h2 = keccak256(b"Transferir 2 ETH a Bob")

    sig1 = ecdsa_sign_with_fixed_nonce(h1, d_real, reused_k)
    sig2 = ecdsa_sign_with_fixed_nonce(h2, d_real, reused_k)

    d_recovered, k_recovered = recover_private_key_from_reused_nonce(
        h1, sig1, h2, sig2, expected_public_key=victim.public_key_point
    )

    # Contraste con RFC 6979 (implementación segura)
    safe_sig1 = ecdsa_sign(h1, d_real, use_jacobian=True)
    safe_sig2 = ecdsa_sign(h2, d_real, use_jacobian=True)

    print(f"Dirección víctima           : {victim.address}")
    print(f"r en firma 1 (nonce fijo)   : {hex(sig1[1])}")
    print(f"r en firma 2 (nonce fijo)   : {hex(sig2[1])}  [r1 == r2: {sig1[1] == sig2[1]}]")
    print(f"Clave privada real d        : 0x{d_real:064x}")
    print(f"Clave privada recuperada d' : 0x{d_recovered:064x}")
    print(f"¿Ataque exitoso (d' == d)?  : {d_recovered == d_real}")
    print(f"¿Nonce recuperado correcto? : {k_recovered in (reused_k, N - reused_k)}")
    print(
        f"Defensa RFC 6979 (r1 != r2) : {safe_sig1[1] != safe_sig2[1]} "
        "(cada mensaje produce un k distinto)"
    )

    print(f"\n{line}\nATAQUE 2 — Maleabilidad de firma (r, N - s) y bloqueo mediante EIP-2\n{line}")

    recipient = EthereumAccount.generate()
    tx = EIP1559Transaction(
        chain_id=11155111,
        nonce=1,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=25_000_000_000,
        gas=21_000,
        to=recipient.address,
        value=10**16,
    )
    signed = sign_transaction(tx, victim.private_key, use_jacobian=True)
    sighash = tx.signing_hash()

    v_mal, r_mal, s_mal = malleate_signature(signed.v, signed.r, signed.s)
    malleated_raw = malleate_eip1559_transaction(signed)
    malleated_hash = keccak256(malleated_raw)

    # Sin EIP-2: la firma maleada pasa la ecuación matemática clásica y recupera el mismo remitente
    passes_without_eip2 = ecdsa_verify(
        sighash, r_mal, s_mal, victim.public_key_point, enforce_low_s=False, use_jacobian=True
    )
    q_mal = ecrecover(sighash, v_mal, r_mal, s_mal, enforce_low_s=False, use_jacobian=True)
    recovered_without_eip2 = public_key_point_to_address(q_mal)

    # Con EIP-2: rechazada por verify_transaction y por ecdsa_verify(..., enforce_low_s=True)
    passes_with_eip2 = ecdsa_verify(
        sighash, r_mal, s_mal, victim.public_key_point, enforce_low_s=True, use_jacobian=True
    )
    tx_valid_with_eip2, _ = verify_transaction(
        malleated_raw, expected_sender=victim.address, use_jacobian=True
    )

    print(f"s original (low-s <= N//2)  : {hex(signed.s)} (<= N//2: {signed.s <= HALF_N})")
    print(f"s maleado (N - s > N//2)    : {hex(s_mal)} (<= N//2: {s_mal <= HALF_N})")
    print(f"tx_hash original            : {signed.tx_hash_hex}")
    print(f"tx_hash maleado             : 0x{malleated_hash.hex()}  [¿cambió?: {malleated_hash != signed.tx_hash}]")
    print(f"SIN EIP-2 -> ecdsa_verify   : {passes_without_eip2}")
    print(f"SIN EIP-2 -> ecrecover      : {recovered_without_eip2} (coincide con víctima: {recovered_without_eip2 == victim.address})")
    print(f"CON EIP-2 -> ecdsa_verify   : {passes_with_eip2} (BLOQUEADA)")
    print(f"CON EIP-2 -> verify_tx      : {tx_valid_with_eip2} (BLOQUEADA)")


if __name__ == "__main__":
    run_attacks_demo()
