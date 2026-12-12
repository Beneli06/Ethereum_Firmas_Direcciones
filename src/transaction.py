"""Construcción, serialización, firmado y verificación de transacciones EIP-1559 (Tipo 2).

Formato de transacción EIP-1559 (Typed Transaction Envelope EIP-2718):
- Sin firmar:
    0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
                 gasLimit, destination, amount, data, accessList])
- Hash a firmar (sighash):
    Keccak-256(payload_sin_firmar)
- Firmada (raw_transaction):
    0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
                 gasLimit, destination, amount, data, accessList,
                 signatureYParity, signatureR, signatureS])
- Hash de la transacción (tx_hash):
    Keccak-256(raw_transaction)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from src.account import (
    keccak256,
    parse_private_key,
    public_key_point_to_address,
    to_checksum_address,
)
from src.rlp import bytes_to_int, rlp_decode, rlp_encode
from src.secp256k1 import HALF_N, N, ecdsa_sign, ecdsa_verify, ecrecover

EIP1559_TX_TYPE: int = 0x02
EIP1559_PREFIX: bytes = bytes([EIP1559_TX_TYPE])

AccessListEntry = Tuple[str, Tuple[bytes, ...]]


def _hex_to_bytes(value: Union[bytes, bytearray, str], expected_len: Optional[int] = None) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        clean = value[2:] if value.startswith(("0x", "0X")) else value
        if len(clean) % 2 != 0:
            raise ValueError("Cadena hexadecimal con longitud impar.")
        raw = bytes.fromhex(clean) if clean else b""
    else:
        raise TypeError("Se esperaba bytes o cadena hexadecimal.")

    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Se esperaban exactamente {expected_len} bytes, recibidos {len(raw)}.")
    return raw


def _normalize_address(address: Optional[Union[str, bytes]]) -> Optional[str]:
    if address is None or address == "" or address == b"":
        return None
    if isinstance(address, (bytes, bytearray)):
        if len(address) != 20:
            raise ValueError("Una dirección en bytes debe tener exactamente 20 bytes.")
        return to_checksum_address(bytes(address).hex())
    if isinstance(address, str):
        return to_checksum_address(address)
    raise TypeError("La dirección destino debe ser str, bytes de 20B o None.")


def _normalize_access_list(
    access_list: Optional[Sequence[Any]],
) -> Tuple[AccessListEntry, ...]:
    if not access_list:
        return ()

    normalized: List[AccessListEntry] = []
    for entry in access_list:
        if isinstance(entry, dict):
            raw_addr = entry["address"]
            raw_keys = entry.get("storageKeys", ())
        elif isinstance(entry, (tuple, list)) and len(entry) == 2:
            raw_addr, raw_keys = entry
        else:
            raise ValueError("Cada entrada de access_list debe ser (address, storage_keys) o dict.")

        addr = _normalize_address(raw_addr)
        if addr is None:
            raise ValueError("Una entrada de access_list no puede tener dirección vacía.")
        keys = tuple(_hex_to_bytes(k, expected_len=32) for k in raw_keys)
        normalized.append((addr, keys))

    return tuple(normalized)


@dataclass(frozen=True)
class EIP1559Transaction:
    """Transacción Ethereum EIP-1559 (Tipo 2) sin firmar."""

    chain_id: int
    nonce: int
    max_priority_fee_per_gas: int
    max_fee_per_gas: int
    gas: int
    to: Optional[str]
    value: int
    data: bytes = b""
    access_list: Tuple[AccessListEntry, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        for field_name in (
            "chain_id",
            "nonce",
            "max_priority_fee_per_gas",
            "max_fee_per_gas",
            "gas",
            "value",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"El campo '{field_name}' debe ser un entero >= 0.")

        if self.max_priority_fee_per_gas > self.max_fee_per_gas:
            raise ValueError("max_priority_fee_per_gas no puede superar max_fee_per_gas.")

        object.__setattr__(self, "to", _normalize_address(self.to))
        object.__setattr__(self, "data", _hex_to_bytes(self.data))
        object.__setattr__(self, "access_list", _normalize_access_list(self.access_list))

    def to_rlp_list(self) -> List[Any]:
        """Devuelve la lista ordenada de campos lista para serializar con rlp_encode."""
        to_bytes = bytes.fromhex(self.to[2:]) if self.to is not None else b""
        rlp_access_list = [
            [bytes.fromhex(addr[2:]), list(keys)] for addr, keys in self.access_list
        ]
        return [
            self.chain_id,
            self.nonce,
            self.max_priority_fee_per_gas,
            self.max_fee_per_gas,
            self.gas,
            to_bytes,
            self.value,
            self.data,
            rlp_access_list,
        ]

    def encode_unsigned(self) -> bytes:
        """Serializa el payload sin firmar: 0x02 || RLP(campos_sin_firmar)."""
        return EIP1559_PREFIX + rlp_encode(self.to_rlp_list())

    def signing_hash(self) -> bytes:
        """Calcula el hash de 32 bytes que se firma con ECDSA: Keccak-256(payload_sin_firmar)."""
        return keccak256(self.encode_unsigned())

    def to_eth_account_dict(self) -> Dict[str, Any]:
        """Convierte la transacción al diccionario estándar aceptado por eth-account."""
        tx_dict: Dict[str, Any] = {
            "type": EIP1559_TX_TYPE,
            "chainId": self.chain_id,
            "nonce": self.nonce,
            "maxPriorityFeePerGas": self.max_priority_fee_per_gas,
            "maxFeePerGas": self.max_fee_per_gas,
            "gas": self.gas,
            "value": self.value,
            "data": self.data,
        }
        if self.to is not None:
            tx_dict["to"] = self.to
        if self.access_list:
            tx_dict["accessList"] = [
                {
                    "address": addr,
                    "storageKeys": ["0x" + key.hex() for key in keys],
                }
                for addr, keys in self.access_list
            ]
        return tx_dict


@dataclass(frozen=True)
class SignedEIP1559Transaction:
    """Transacción EIP-1559 firmada, lista para verificación o envío por JSON-RPC."""

    transaction: EIP1559Transaction
    v: int  # y_parity en {0, 1}
    r: int
    s: int
    raw_transaction: bytes
    tx_hash: bytes

    @property
    def raw_transaction_hex(self) -> str:
        return "0x" + self.raw_transaction.hex()

    @property
    def tx_hash_hex(self) -> str:
        return "0x" + self.tx_hash.hex()


def sign_transaction(
    tx: EIP1559Transaction,
    private_key: Union[bytes, str, int],
    *,
    use_jacobian: bool = False,
) -> SignedEIP1559Transaction:
    """Firma una transacción EIP-1559 usando RFC 6979 + EIP-2 y serializa el raw_transaction."""
    priv_bytes = parse_private_key(private_key)
    d = int.from_bytes(priv_bytes, "big")

    sighash = tx.signing_hash()
    v, r, s = ecdsa_sign(sighash, d, use_jacobian=use_jacobian)

    signed_fields = tx.to_rlp_list() + [v, r, s]
    raw_tx = EIP1559_PREFIX + rlp_encode(signed_fields)
    tx_hash = keccak256(raw_tx)

    return SignedEIP1559Transaction(
        transaction=tx,
        v=v,
        r=r,
        s=s,
        raw_transaction=raw_tx,
        tx_hash=tx_hash,
    )


def decode_signed_transaction(raw_tx: Union[bytes, str]) -> SignedEIP1559Transaction:
    """Decodifica un raw_transaction EIP-1559 (0x02 || RLP(...)) en sus campos estructurados."""
    raw = _hex_to_bytes(raw_tx)
    if len(raw) < 2 or raw[0] != EIP1559_TX_TYPE:
        raise ValueError("La transacción no tiene el prefijo de tipo EIP-1559 (0x02).")

    decoded = rlp_decode(raw[1:])
    if not isinstance(decoded, list) or len(decoded) != 12:
        raise ValueError("Una transacción EIP-1559 firmada debe contener exactamente 12 campos RLP.")

    (
        chain_id_b,
        nonce_b,
        max_prio_b,
        max_fee_b,
        gas_b,
        to_b,
        value_b,
        data_b,
        access_list_raw,
        v_b,
        r_b,
        s_b,
    ) = decoded

    if not all(
        isinstance(x, bytes)
        for x in (
            chain_id_b,
            nonce_b,
            max_prio_b,
            max_fee_b,
            gas_b,
            to_b,
            value_b,
            data_b,
            v_b,
            r_b,
            s_b,
        )
    ):
        raise ValueError("Formato inválido en los campos escalares de la transacción RLP.")

    if not isinstance(access_list_raw, list):
        raise ValueError("El campo accessList debe ser una lista RLP.")

    parsed_access_list: List[AccessListEntry] = []
    for entry in access_list_raw:
        if not isinstance(entry, list) or len(entry) != 2:
            raise ValueError("Entrada inválida en accessList.")
        addr_bytes, storage_keys_raw = entry
        if not isinstance(addr_bytes, bytes) or len(addr_bytes) != 20:
            raise ValueError("Dirección inválida en accessList (se esperan 20 bytes).")
        if not isinstance(storage_keys_raw, list):
            raise ValueError("storageKeys en accessList debe ser una lista.")
        keys: List[bytes] = []
        for sk in storage_keys_raw:
            if not isinstance(sk, bytes) or len(sk) != 32:
                raise ValueError("Cada storageKey en accessList debe tener 32 bytes.")
            keys.append(sk)
        parsed_access_list.append((to_checksum_address(addr_bytes.hex()), tuple(keys)))

    if len(to_b) not in (0, 20):
        raise ValueError("El campo 'to' debe medir 0 bytes (creación de contrato) o 20 bytes.")

    tx = EIP1559Transaction(
        chain_id=bytes_to_int(chain_id_b),
        nonce=bytes_to_int(nonce_b),
        max_priority_fee_per_gas=bytes_to_int(max_prio_b),
        max_fee_per_gas=bytes_to_int(max_fee_b),
        gas=bytes_to_int(gas_b),
        to=to_checksum_address(to_b.hex()) if len(to_b) == 20 else None,
        value=bytes_to_int(value_b),
        data=data_b,
        access_list=tuple(parsed_access_list),
    )

    v = bytes_to_int(v_b)
    r = bytes_to_int(r_b)
    s = bytes_to_int(s_b)

    if v not in (0, 1):
        raise ValueError(f"y_parity inválido en EIP-1559: {v} (debe ser 0 o 1).")
    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("Componentes r o s fuera del rango válido [1, N - 1].")
    if s > HALF_N:
        raise ValueError("Firma no canónica: incumple EIP-2 (s > N // 2).")

    return SignedEIP1559Transaction(
        transaction=tx,
        v=v,
        r=r,
        s=s,
        raw_transaction=raw,
        tx_hash=keccak256(raw),
    )


def recover_sender(
    raw_tx: Union[bytes, str],
    *,
    use_jacobian: bool = False,
) -> str:
    """Recupera la dirección EIP-55 del remitente sin campo 'from' usando ecrecover."""
    signed = decode_signed_transaction(raw_tx)
    sighash = signed.transaction.signing_hash()
    q_point = ecrecover(sighash, signed.v, signed.r, signed.s, use_jacobian=use_jacobian)
    return public_key_point_to_address(q_point)


def verify_transaction(
    raw_tx: Union[bytes, str],
    expected_sender: Optional[str] = None,
    *,
    use_jacobian: bool = False,
) -> Tuple[bool, Optional[str]]:
    """Verifica una transacción EIP-1559 mediante ecrecover + ecdsa_verify directo.

    Devuelve (es_valida, direccion_recuperada).
    """
    try:
        signed = decode_signed_transaction(raw_tx)
        sighash = signed.transaction.signing_hash()
        q_point = ecrecover(sighash, signed.v, signed.r, signed.s, use_jacobian=use_jacobian)
        if not ecdsa_verify(sighash, signed.r, signed.s, q_point, use_jacobian=use_jacobian):
            return False, None
        recovered_sender = public_key_point_to_address(q_point)
    except (ValueError, TypeError):
        return False, None

    if expected_sender is not None:
        try:
            expected_norm = to_checksum_address(expected_sender)
        except ValueError:
            return False, recovered_sender
        if recovered_sender != expected_norm:
            return False, recovered_sender

    return True, recovered_sender
