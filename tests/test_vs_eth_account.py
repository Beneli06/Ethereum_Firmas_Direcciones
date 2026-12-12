"""Batería de pruebas automatizadas comparando bit a bit contra eth-account."""

from __future__ import annotations

import secrets
from typing import List

import pytest
from eth_account import Account

from src.account import (
    EthereumAccount,
    compare_keccak_vs_sha3,
    generate_private_key,
    is_valid_checksum_address,
    keccak256,
    private_key_to_public_key,
    public_key_bytes_to_point,
    to_checksum_address,
)
from src.rlp import bytes_to_int, int_to_min_bytes, rlp_decode, rlp_encode
from src.secp256k1 import (
    G,
    HALF_N,
    N,
    ecdsa_sign,
    ecdsa_verify,
    ecrecover,
    is_on_curve,
    point_add,
    point_double,
    point_neg,
    scalar_mult,
)
from src.transaction import (
    EIP1559Transaction,
    decode_signed_transaction,
    recover_sender,
    sign_transaction,
    verify_transaction,
)


def _get_lib_raw_tx(lib_signed: object) -> bytes:
    raw = getattr(lib_signed, "raw_transaction", None)
    if raw is None:
        raw = getattr(lib_signed, "rawTransaction")
    return bytes(raw)


# ======================================================================
# 1. Pruebas unitarias de secp256k1
# ======================================================================


def test_secp256k1_group_laws() -> None:
    assert is_on_curve(G)
    assert is_on_curve(None)
    assert scalar_mult(1, G) == G
    assert scalar_mult(2, G) == point_double(G)
    assert scalar_mult(3, G) == point_add(point_double(G), G)
    # P + (-P) = O
    assert point_add(G, point_neg(G)) is None
    # N * G = O (orden del subgrupo)
    assert scalar_mult(N, G) is None
    # (N - 1) * G = -G
    assert scalar_mult(N - 1, G) == point_neg(G)

    # Asociatividad y conmutatividad: (a + b) * G == a * G + b * G
    a = 123456789
    b = 987654321
    pa = scalar_mult(a, G)
    pb = scalar_mult(b, G)
    assert point_add(pa, pb) == point_add(pb, pa)
    assert point_add(pa, pb) == scalar_mult(a + b, G)


def test_ecdsa_sign_verify_and_ecrecover() -> None:
    priv = generate_private_key()
    d = int.from_bytes(priv, "big")
    pub_point = scalar_mult(d, G)
    assert pub_point is not None

    msg_hash = keccak256(b"criptografia-ethereum-variante-a")
    v, r, s = ecdsa_sign(msg_hash, d)

    # Determinismo RFC 6979
    assert ecdsa_sign(msg_hash, d) == (v, r, s)
    # Normalización EIP-2 (low-s)
    assert v in (0, 1)
    assert 1 <= r < N
    assert 1 <= s <= HALF_N

    assert ecdsa_verify(msg_hash, r, s, pub_point)
    assert ecrecover(msg_hash, v, r, s) == pub_point
    # También soporta formato legacy 27/28
    assert ecrecover(msg_hash, v + 27, r, s) == pub_point

    # Mensaje alterado debe fallar verificación
    bad_hash = keccak256(b"mensaje-alterado")
    assert not ecdsa_verify(bad_hash, r, s, pub_point)

    # Firma high-s (maleada) debe rechazarse con enforce_low_s=True
    high_s = N - s
    assert not ecdsa_verify(msg_hash, r, high_s, pub_point, enforce_low_s=True)
    with pytest.raises(ValueError):
        ecrecover(msg_hash, v ^ 1, r, high_s, enforce_low_s=True)


# ======================================================================
# 2. Pruebas de Keccak-256 vs SHA3-256 y EIP-55
# ======================================================================


def test_keccak256_differs_from_nist_sha3() -> None:
    keccak_empty, sha3_empty = compare_keccak_vs_sha3(b"")
    # Vectores canónicos conocidos para cadena vacía
    assert keccak_empty == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert sha3_empty == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    assert keccak_empty != sha3_empty


@pytest.mark.parametrize(
    "expected_checksum",
    [
        # Vectores oficiales de la especificación EIP-55
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ],
)
def test_eip55_official_vectors(expected_checksum: str) -> None:
    assert to_checksum_address(expected_checksum.lower()) == expected_checksum
    assert to_checksum_address(expected_checksum.upper()) == expected_checksum
    assert is_valid_checksum_address(expected_checksum)
    assert not is_valid_checksum_address(expected_checksum.lower())


def test_invalid_private_keys_rejected() -> None:
    with pytest.raises(ValueError):
        EthereumAccount.from_private_key(0)
    with pytest.raises(ValueError):
        EthereumAccount.from_private_key(N)
    with pytest.raises(ValueError):
        EthereumAccount.from_private_key(b"\x00" * 32)
    with pytest.raises(ValueError):
        EthereumAccount.from_private_key(b"\x01" * 31)


# ======================================================================
# 3. Pruebas de RLP (Yellow Paper, Apéndice B)
# ======================================================================


def test_rlp_official_vectors() -> None:
    assert rlp_encode(b"dog") == b"\x83dog"
    assert rlp_encode([b"cat", b"dog"]) == b"\xc8\x83cat\x83dog"
    assert rlp_encode(b"") == b"\x80"
    assert rlp_encode([]) == b"\xc0"
    assert rlp_encode(0) == b"\x80"
    assert rlp_encode(b"\x00") == b"\x00"
    assert rlp_encode(15) == b"\x0f"
    assert rlp_encode(1024) == b"\x82\x04\x00"
    assert rlp_encode([[], [[]], [[], [[]]]]) == b"\xc7\xc0\xc1\xc0\xc3\xc0\xc1\xc0"

    long_str = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit"
    assert len(long_str) == 56
    assert rlp_encode(long_str) == b"\xb8\x38" + long_str

    # Roundtrip encode -> decode
    nested = [int_to_min_bytes(0), int_to_min_bytes(11155111), long_str, [b"a", b"b" * 60]]
    encoded = rlp_encode(nested)
    assert rlp_decode(encoded) == nested


def test_rlp_non_canonical_rejected() -> None:
    # Byte < 0x80 envuelto indebidamente con prefijo 0x81
    with pytest.raises(ValueError):
        rlp_decode(b"\x81\x05")
    # Entero con cero a la izquierda
    with pytest.raises(ValueError):
        bytes_to_int(b"\x00")
    with pytest.raises(ValueError):
        bytes_to_int(b"\x00\x01")
    # Bytes sobrantes
    with pytest.raises(ValueError):
        rlp_decode(b"\x83dog\x00")


# ======================================================================
# 4. Comparación bit a bit contra eth-account: Cuentas
# ======================================================================


def test_30_random_accounts_match_eth_account() -> None:
    # Incluye casos límite (d = 1, d = N - 1) más 28 claves aleatorias
    test_keys: List[bytes] = [
        (1).to_bytes(32, "big"),
        (N - 1).to_bytes(32, "big"),
    ] + [generate_private_key() for _ in range(28)]

    for priv in test_keys:
        ours = EthereumAccount.from_private_key(priv)
        lib = Account.from_key(priv)

        assert ours.address == lib.address
        assert is_valid_checksum_address(ours.address)
        assert len(ours.public_key) == 64
        assert private_key_to_public_key(priv) == ours.public_key
        assert public_key_bytes_to_point(ours.public_key) == ours.public_key_point


# ======================================================================
# 5. Comparación bit a bit contra eth-account: Transacciones EIP-1559
# ======================================================================


def test_30_random_eip1559_transactions_match_eth_account() -> None:
    chain_ids = [1, 11155111, 10, 42161, 8453]

    for i in range(30):
        sender_priv = generate_private_key()
        sender = EthereumAccount.from_private_key(sender_priv)
        recipient = EthereumAccount.generate().address if i % 5 != 0 else None

        max_prio = secrets.randbelow(5_000_000_000)
        max_fee = max_prio + secrets.randbelow(50_000_000_000) + 1
        data = secrets.token_bytes(secrets.choice([0, 4, 32, 68]))

        access_list = ()
        if i % 6 == 0:
            al_addr = EthereumAccount.generate().address
            al_keys = tuple(secrets.token_bytes(32) for _ in range(2))
            access_list = ((al_addr, al_keys),)

        tx = EIP1559Transaction(
            chain_id=chain_ids[i % len(chain_ids)],
            nonce=secrets.randbelow(10_000),
            max_priority_fee_per_gas=max_prio,
            max_fee_per_gas=max_fee,
            gas=21_000 + len(data) * 16 + (100_000 if recipient is None else 0),
            to=recipient,
            value=0 if i % 4 == 0 else secrets.randbelow(10**20),
            data=data,
            access_list=access_list,
        )

        our_signed = sign_transaction(tx, sender_priv)
        lib_signed = Account.sign_transaction(tx.to_eth_account_dict(), sender_priv)

        lib_raw_tx = _get_lib_raw_tx(lib_signed)
        lib_tx_hash = bytes(lib_signed.hash)

        # Igualdad exacta en firma (v, r, s), raw_transaction y tx_hash
        assert our_signed.v == lib_signed.v
        assert our_signed.r == lib_signed.r
        assert our_signed.s == lib_signed.s
        assert our_signed.raw_transaction == lib_raw_tx
        assert our_signed.tx_hash == lib_tx_hash

        # Decodificación fiel de nuestra propia transacción firmada
        decoded = decode_signed_transaction(our_signed.raw_transaction)
        assert decoded == our_signed

        # Recuperación del remitente sin campo 'from' y verificación directa
        our_recovered = recover_sender(our_signed.raw_transaction)
        lib_recovered = Account.recover_transaction(our_signed.raw_transaction)
        assert our_recovered == lib_recovered == sender.address

        is_valid, verified_sender = verify_transaction(
            our_signed.raw_transaction,
            expected_sender=sender.address,
        )
        assert is_valid is True
        assert verified_sender == sender.address


def test_tampered_transaction_fails_verification() -> None:
    sender = EthereumAccount.generate()
    recipient = EthereumAccount.generate()

    tx = EIP1559Transaction(
        chain_id=11155111,
        nonce=7,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=25_000_000_000,
        gas=21_000,
        to=recipient.address,
        value=5 * 10**16,
    )
    signed = sign_transaction(tx, sender.private_key)

    # 1. Verificación contra otro remitente falla
    ok_wrong_sender, recovered = verify_transaction(
        signed.raw_transaction,
        expected_sender=recipient.address,
    )
    assert ok_wrong_sender is False
    assert recovered == sender.address

    # 2. Alterar un byte de la firma cambia el remitente recuperado (o invalida)
    tampered_sig = bytearray(signed.raw_transaction)
    tampered_sig[-1] ^= 0xFF
    ok_tampered, _ = verify_transaction(bytes(tampered_sig), expected_sender=sender.address)
    assert ok_tampered is False

    # 3. Prefijo de tipo incorrecto falla
    bad_prefix = b"\x01" + signed.raw_transaction[1:]
    ok_prefix, recovered_prefix = verify_transaction(bad_prefix)
    assert ok_prefix is False
    assert recovered_prefix is None
