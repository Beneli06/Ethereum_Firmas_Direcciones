"""Generación de cuentas Ethereum, hashing Keccak-256 y checksum EIP-55.

Flujo de derivación:
    clave privada (32 bytes, 1 <= d < N)
        -> clave pública Q = d * G (64 bytes sin prefijo 0x04)
        -> Keccak-256(clave pública)
        -> últimos 20 bytes
        -> dirección hexadecimal con checksum EIP-55
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Tuple, Union

from Crypto.Hash import keccak

from src.secp256k1 import G, N, is_on_curve, scalar_mult, scalar_mult_jacobian


def keccak256(data: bytes) -> bytes:
    """Calcula el hash Keccak-256 original utilizado por Ethereum (padding 0x01).

    IMPORTANTE: No es equivalente a hashlib.sha3_256 (estándar NIST FIPS 202,
    que utiliza padding 0x06).
    """
    hasher = keccak.new(digest_bits=256)
    hasher.update(data)
    return hasher.digest()


def compare_keccak_vs_sha3(data: bytes) -> Tuple[str, str]:
    """Devuelve (keccak256_hex, sha3_256_hex) para contrastar ambos algoritmos."""
    return keccak256(data).hex(), hashlib.sha3_256(data).hexdigest()


def generate_private_key() -> bytes:
    """Genera una clave privada criptográficamente segura de 32 bytes (1 <= d < N)."""
    d = secrets.randbelow(N - 1) + 1
    return d.to_bytes(32, "big")


def parse_private_key(private_key: Union[bytes, str, int]) -> bytes:
    """Normaliza una clave privada (bytes, hex str o int) a exactamente 32 bytes válidos."""
    if isinstance(private_key, int):
        if not (1 <= private_key < N):
            raise ValueError("La clave privada entera debe cumplir 1 <= d < N.")
        return private_key.to_bytes(32, "big")

    if isinstance(private_key, str):
        hex_str = private_key[2:] if private_key.startswith(("0x", "0X")) else private_key
        if len(hex_str) != 64:
            raise ValueError("La clave privada hexadecimal debe tener 64 caracteres (32 bytes).")
        raw = bytes.fromhex(hex_str)
    elif isinstance(private_key, (bytes, bytearray)):
        raw = bytes(private_key)
    else:
        raise TypeError("La clave privada debe ser bytes, str hexadecimal o int.")

    if len(raw) != 32:
        raise ValueError("La clave privada debe tener exactamente 32 bytes.")

    d = int.from_bytes(raw, "big")
    if not (1 <= d < N):
        raise ValueError("La clave privada debe cumplir 1 <= d < N.")

    return raw


def public_key_point_to_bytes(point: Tuple[int, int]) -> bytes:
    """Serializa un punto Q = (x, y) a 64 bytes sin comprimir y sin prefijo 0x04."""
    if not is_on_curve(point):
        raise ValueError("El punto de clave pública no pertenece a secp256k1.")
    x, y = point
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def public_key_bytes_to_point(public_key: bytes) -> Tuple[int, int]:
    """Deserializa una clave pública de 64 bytes (o 65 bytes con prefijo 0x04) a (x, y)."""
    if len(public_key) == 65 and public_key[0] == 0x04:
        public_key = public_key[1:]
    if len(public_key) != 64:
        raise ValueError("La clave pública sin comprimir debe tener 64 bytes (sin 0x04).")
    x = int.from_bytes(public_key[:32], "big")
    y = int.from_bytes(public_key[32:], "big")
    point = (x, y)
    if not is_on_curve(point):
        raise ValueError("La clave pública decodificada no pertenece a secp256k1.")
    return point


def private_key_to_public_key(
    private_key: Union[bytes, str, int],
    *,
    use_jacobian: bool = False,
) -> bytes:
    """Deriva la clave pública de 64 bytes (x || y, sin prefijo 0x04) desde la clave privada."""
    priv_bytes = parse_private_key(private_key)
    d = int.from_bytes(priv_bytes, "big")
    point = scalar_mult_jacobian(d, G) if use_jacobian else scalar_mult(d, G)
    if point is None:
        raise RuntimeError("Multiplicación escalar inesperada resultó en punto en el infinito.")
    return public_key_point_to_bytes(point)


def to_checksum_address(address: str) -> str:
    """Aplica el checksum EIP-55 (mayúsculas/minúsculas según Keccak-256) a una dirección."""
    clean = address[2:] if address.startswith(("0x", "0X")) else address
    if len(clean) != 40:
        raise ValueError("Una dirección Ethereum debe tener 40 dígitos hexadecimales (20 bytes).")
    # Validar que todos los caracteres son hexadecimales
    int(clean, 16)

    lower_addr = clean.lower()
    addr_hash = keccak256(lower_addr.encode("ascii")).hex()

    checksummed = []
    for char, hash_nibble in zip(lower_addr, addr_hash):
        if char in "abcdef" and int(hash_nibble, 16) >= 8:
            checksummed.append(char.upper())
        else:
            checksummed.append(char)

    return "0x" + "".join(checksummed)


def is_valid_checksum_address(address: str) -> bool:
    """Comprueba si una dirección Ethereum tiene formato y checksum EIP-55 válidos."""
    if not isinstance(address, str) or not address.startswith("0x") or len(address) != 42:
        return False
    try:
        return address == to_checksum_address(address)
    except ValueError:
        return False


def public_key_to_address(public_key: bytes) -> str:
    """Deriva la dirección Ethereum con checksum EIP-55 a partir de la clave pública de 64 bytes."""
    if len(public_key) == 65 and public_key[0] == 0x04:
        public_key = public_key[1:]
    if len(public_key) != 64:
        raise ValueError("La clave pública debe tener 64 bytes (sin prefijo 0x04).")

    digest = keccak256(public_key)
    raw_address_hex = digest[-20:].hex()
    return to_checksum_address(raw_address_hex)


def public_key_point_to_address(point: Tuple[int, int]) -> str:
    """Deriva la dirección EIP-55 directamente desde un punto Q = (x, y)."""
    return public_key_to_address(public_key_point_to_bytes(point))


@dataclass(frozen=True)
class EthereumAccount:
    """Representación inmutable de una cuenta EOA (Externally Owned Account) en Ethereum."""

    private_key: bytes
    public_key: bytes
    public_key_point: Tuple[int, int]
    address: str

    @property
    def private_key_hex(self) -> str:
        return "0x" + self.private_key.hex()

    @property
    def public_key_hex(self) -> str:
        return "0x" + self.public_key.hex()

    @classmethod
    def from_private_key(
        cls,
        private_key: Union[bytes, str, int],
        *,
        use_jacobian: bool = False,
    ) -> "EthereumAccount":
        priv_bytes = parse_private_key(private_key)
        d = int.from_bytes(priv_bytes, "big")
        point = scalar_mult_jacobian(d, G) if use_jacobian else scalar_mult(d, G)
        if point is None:
            raise RuntimeError("Clave pública inválida.")
        pub_bytes = public_key_point_to_bytes(point)
        address = public_key_to_address(pub_bytes)
        return cls(
            private_key=priv_bytes,
            public_key=pub_bytes,
            public_key_point=point,
            address=address,
        )

    @classmethod
    def generate(cls) -> "EthereumAccount":
        return cls.from_private_key(generate_private_key())
