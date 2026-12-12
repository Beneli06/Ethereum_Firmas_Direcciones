"""Batería de pruebas automatizadas: secp256k1, Keccak-256, RLP, EIP-1559, ataques y Sepolia."""

from __future__ import annotations

import hashlib
import secrets
from typing import Any, Dict, List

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
    public_key_point_to_address,
    to_checksum_address,
)
from src.attacks import (
    ecdsa_sign_with_fixed_nonce,
    malleate_eip1559_transaction,
    malleate_signature,
    recover_private_key_from_reused_nonce,
)
from src.keccak import keccak256_pure, sha3_256_pure
from src.rlp import bytes_to_int, int_to_min_bytes, rlp_decode, rlp_encode
from src.secp256k1 import (
    G,
    HALF_N,
    N,
    ecdsa_sign,
    ecdsa_verify,
    ecrecover,
    from_jacobian,
    is_on_curve,
    jacobian_add,
    jacobian_double,
    point_add,
    point_double,
    point_neg,
    scalar_mult,
    scalar_mult_jacobian,
    to_jacobian,
)
from src.sepolia_rpc import SEPOLIA_CHAIN_ID, audit_block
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
# 1. Pruebas unitarias de secp256k1 (Afines y Jacobianas)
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


def test_jacobian_matches_affine_and_ecdsa() -> None:
    # Casos borde
    assert scalar_mult_jacobian(0, G) is None
    assert scalar_mult_jacobian(N, G) is None
    assert scalar_mult_jacobian(1, G) == G
    assert scalar_mult_jacobian(2, G) == point_double(G)
    assert scalar_mult_jacobian(N - 1, G) == point_neg(G)
    assert scalar_mult_jacobian(5, None) is None

    # Suma y doblado directos en jacobianas (incluyendo P + (-P) = O y P + P)
    jg = to_jacobian(G)
    jneg = to_jacobian(point_neg(G))
    assert from_jacobian(jacobian_double(jg)) == point_double(G)
    assert from_jacobian(jacobian_add(jg, jg)) == point_double(G)
    assert from_jacobian(jacobian_add(jg, jneg)) is None

    # 20 escalares aleatorios: igualdad exacta Afín == Jacobiano
    for _ in range(20):
        k = secrets.randbelow(N - 1) + 1
        assert scalar_mult_jacobian(k, G) == scalar_mult(k, G)

    # ECDSA completo en modo jacobiano == modo afín
    d = secrets.randbelow(N - 1) + 1
    msg_hash = keccak256(b"test-jacobian-ecdsa")
    sig_aff = ecdsa_sign(msg_hash, d, use_jacobian=False)
    sig_jac = ecdsa_sign(msg_hash, d, use_jacobian=True)
    assert sig_aff == sig_jac

    pub = scalar_mult_jacobian(d, G)
    assert ecdsa_verify(msg_hash, sig_jac[1], sig_jac[2], pub, use_jacobian=True)
    assert ecrecover(msg_hash, *sig_jac, use_jacobian=True) == pub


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
# 2. Pruebas de Keccak-256 propio (Python) vs pycryptodome y SHA3-256
# ======================================================================


def test_keccak256_differs_from_nist_sha3() -> None:
    keccak_empty, sha3_empty = compare_keccak_vs_sha3(b"")
    assert keccak_empty == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert sha3_empty == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    assert keccak_empty != sha3_empty


@pytest.mark.parametrize(
    "length",
    # Incluye todas las fronteras críticas de bloque de tasa r = 136 bytes
    [0, 1, 3, 32, 64, 134, 135, 136, 137, 271, 272, 273, 500],
)
def test_pure_keccak256_matches_pycryptodome_and_sha3(length: int) -> None:
    payload = secrets.token_bytes(length)
    assert keccak256_pure(payload) == keccak256(payload)
    assert sha3_256_pure(payload) == hashlib.sha3_256(payload).digest()
    assert keccak256_pure(payload) != sha3_256_pure(payload)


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

    nested = [int_to_min_bytes(0), int_to_min_bytes(11155111), long_str, [b"a", b"b" * 60]]
    encoded = rlp_encode(nested)
    assert rlp_decode(encoded) == nested


def test_rlp_non_canonical_rejected() -> None:
    with pytest.raises(ValueError):
        rlp_decode(b"\x81\x05")
    with pytest.raises(ValueError):
        bytes_to_int(b"\x00")
    with pytest.raises(ValueError):
        bytes_to_int(b"\x00\x01")
    with pytest.raises(ValueError):
        rlp_decode(b"\x83dog\x00")


# ======================================================================
# 4. Comparación bit a bit contra eth-account: Cuentas y Transacciones
# ======================================================================


def test_30_random_accounts_match_eth_account() -> None:
    test_keys: List[bytes] = [
        (1).to_bytes(32, "big"),
        (N - 1).to_bytes(32, "big"),
    ] + [generate_private_key() for _ in range(28)]

    for priv in test_keys:
        ours = EthereumAccount.from_private_key(priv, use_jacobian=True)
        lib = Account.from_key(priv)

        assert ours.address == lib.address
        assert is_valid_checksum_address(ours.address)
        assert len(ours.public_key) == 64
        assert private_key_to_public_key(priv, use_jacobian=True) == ours.public_key
        assert public_key_bytes_to_point(ours.public_key) == ours.public_key_point


def test_30_random_eip1559_transactions_match_eth_account() -> None:
    chain_ids = [1, 11155111, 10, 42161, 8453]

    for i in range(30):
        sender_priv = generate_private_key()
        sender = EthereumAccount.from_private_key(sender_priv, use_jacobian=True)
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

        our_signed = sign_transaction(tx, sender_priv, use_jacobian=True)
        lib_signed = Account.sign_transaction(tx.to_eth_account_dict(), sender_priv)

        lib_raw_tx = _get_lib_raw_tx(lib_signed)
        lib_tx_hash = bytes(lib_signed.hash)

        assert our_signed.v == lib_signed.v
        assert our_signed.r == lib_signed.r
        assert our_signed.s == lib_signed.s
        assert our_signed.raw_transaction == lib_raw_tx
        assert our_signed.tx_hash == lib_tx_hash

        decoded = decode_signed_transaction(our_signed.raw_transaction)
        assert decoded == our_signed

        our_recovered = recover_sender(our_signed.raw_transaction, use_jacobian=True)
        lib_recovered = Account.recover_transaction(our_signed.raw_transaction)
        assert our_recovered == lib_recovered == sender.address

        is_valid, verified_sender = verify_transaction(
            our_signed.raw_transaction,
            expected_sender=sender.address,
            use_jacobian=True,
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
    signed = sign_transaction(tx, sender.private_key, use_jacobian=True)

    ok_wrong_sender, recovered = verify_transaction(
        signed.raw_transaction,
        expected_sender=recipient.address,
        use_jacobian=True,
    )
    assert ok_wrong_sender is False
    assert recovered == sender.address

    tampered_sig = bytearray(signed.raw_transaction)
    tampered_sig[-1] ^= 0xFF
    ok_tampered, _ = verify_transaction(
        bytes(tampered_sig), expected_sender=sender.address, use_jacobian=True
    )
    assert ok_tampered is False

    bad_prefix = b"\x01" + signed.raw_transaction[1:]
    ok_prefix, recovered_prefix = verify_transaction(bad_prefix, use_jacobian=True)
    assert ok_prefix is False
    assert recovered_prefix is None


# ======================================================================
# 5. Pruebas de ataques clásicos (nonce repetido y maleabilidad EIP-2)
# ======================================================================


@pytest.mark.parametrize("normalize_low_s", [False, True])
def test_attack_reused_nonce_recovers_private_key(normalize_low_s: bool) -> None:
    # 8 pruebas por modo aseguran cubrir el caso en que solo una firma sufre inversión EIP-2
    for i in range(8):
        d_real = secrets.randbelow(N - 1) + 1
        k_reused = secrets.randbelow(N - 1) + 1
        h1 = keccak256(f"msg-a-{i}".encode())
        h2 = keccak256(f"msg-b-{i}".encode())

        sig1 = ecdsa_sign_with_fixed_nonce(h1, d_real, k_reused, normalize_low_s=normalize_low_s)
        sig2 = ecdsa_sign_with_fixed_nonce(h2, d_real, k_reused, normalize_low_s=normalize_low_s)
        assert sig1[1] == sig2[1]  # Mismo r delata el mismo k

        d_rec, k_rec = recover_private_key_from_reused_nonce(h1, sig1, h2, sig2)
        assert d_rec == d_real
        assert k_rec in (k_reused, N - k_reused)


def test_attack_malleability_and_eip2_defense() -> None:
    sender = EthereumAccount.generate()
    recipient = EthereumAccount.generate()

    tx = EIP1559Transaction(
        chain_id=SEPOLIA_CHAIN_ID,
        nonce=3,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=20_000_000_000,
        gas=21_000,
        to=recipient.address,
        value=123456789,
    )
    signed = sign_transaction(tx, sender.private_key, use_jacobian=True)
    sighash = tx.signing_hash()

    v_mal, r_mal, s_mal = malleate_signature(signed.v, signed.r, signed.s)
    assert s_mal > HALF_N
    assert v_mal == (signed.v ^ 1)

    # Sin EIP-2: matemáticamente válida y recupera el mismo remitente
    assert ecdsa_verify(
        sighash, r_mal, s_mal, sender.public_key_point, enforce_low_s=False, use_jacobian=True
    )
    q_mal = ecrecover(sighash, v_mal, r_mal, s_mal, enforce_low_s=False, use_jacobian=True)
    assert public_key_point_to_address(q_mal) == sender.address

    # Con EIP-2: bloqueada por ecdsa_verify, ecrecover y verify_transaction
    assert not ecdsa_verify(
        sighash, r_mal, s_mal, sender.public_key_point, enforce_low_s=True, use_jacobian=True
    )
    with pytest.raises(ValueError):
        ecrecover(sighash, v_mal, r_mal, s_mal, enforce_low_s=True, use_jacobian=True)

    malleated_raw = malleate_eip1559_transaction(signed)
    assert keccak256(malleated_raw) != signed.tx_hash
    valid, recovered = verify_transaction(
        malleated_raw, expected_sender=sender.address, use_jacobian=True
    )
    assert valid is False
    assert recovered is None


# ======================================================================
# 6. Pruebas offline del auditor forense de bloques Sepolia (JSON-RPC)
# ======================================================================


def test_sepolia_block_audit_offline_fixture() -> None:
    """Simula un bloque JSON-RPC de Sepolia firmado por eth-account y lo audita con nuestro código."""
    rpc_txs: List[Dict[str, Any]] = [
        # Transacción Tipo 0 (legacy): el auditor EIP-1559 debe omitirla sin fallar
        {"type": "0x0", "hash": "0x" + "11" * 32, "from": "0x" + "22" * 20},
    ]

    for i in range(3):
        sender_priv = generate_private_key()
        sender_addr = Account.from_key(sender_priv).address
        to_addr = EthereumAccount.generate().address if i != 2 else None
        data_bytes = b"" if i == 0 else b"\xa9\x05\x9c\xbb" + secrets.token_bytes(32)
        al = (
            [{"address": EthereumAccount.generate().address, "storageKeys": ["0x" + secrets.token_bytes(32).hex()]}]
            if i == 1
            else []
        )

        tx_dict: Dict[str, Any] = {
            "type": 2,
            "chainId": SEPOLIA_CHAIN_ID,
            "nonce": i,
            "maxPriorityFeePerGas": 1_000_000_000,
            "maxFeePerGas": 25_000_000_000,
            "gas": 50_000,
            "value": i * 10**15,
            "data": data_bytes,
            "accessList": al,
        }
        if to_addr is not None:
            tx_dict["to"] = to_addr

        lib_signed = Account.sign_transaction(tx_dict, sender_priv)

        rpc_txs.append(
            {
                "type": "0x2",
                "chainId": hex(SEPOLIA_CHAIN_ID),
                "nonce": hex(i),
                "maxPriorityFeePerGas": hex(1_000_000_000),
                "maxFeePerGas": hex(25_000_000_000),
                "gas": hex(50_000),
                "to": to_addr.lower() if to_addr is not None else None,
                "value": hex(i * 10**15),
                "input": "0x" + data_bytes.hex(),
                "accessList": al,
                "yParity": hex(lib_signed.v),
                "v": hex(lib_signed.v),
                "r": hex(lib_signed.r),
                "s": hex(lib_signed.s),
                "hash": "0x" + bytes(lib_signed.hash).hex(),
                "from": sender_addr.lower(),
            }
        )

    fake_block = {
        "number": hex(7_500_000),
        "hash": "0x" + "ab" * 32,
        "transactions": rpc_txs,
    }

    report = audit_block(fake_block, max_txs=10)
    assert report.block_number == 7_500_000
    assert report.total_transactions == 4
    assert report.eip1559_found == 3
    assert len(report.results) == 3
    assert report.all_passed is True
