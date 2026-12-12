"""Implementación desde cero en Python puro de la esponja Keccak-f[1600]: Keccak-256 y SHA3-256.

Permite demostrar de forma directa que Ethereum (Keccak-256) y NIST FIPS 202 (SHA3-256)
comparten exactamente la misma permutación Keccak-f[1600] (24 rondas: theta, rho, pi, chi, iota)
con tasa r = 1088 bits (136 bytes) y capacidad c = 512 bits, difiriendo ÚNICAMENTE en el byte
separador de dominio del relleno pad10*1:
- Keccak-256 (Ethereum): sufijo 0x01
- SHA3-256   (NIST):     sufijo 0x06
"""

from __future__ import annotations

from typing import List, Tuple

MASK64: int = (1 << 64) - 1
RATE_BYTES_256: int = 136  # r = 1088 bits, c = 512 bits (b = r + c = 1600 bits)
DIGEST_BYTES_256: int = 32  # 256 bits

# Constantes de ronda de iota para las 24 rondas de Keccak-f[1600]
ROUND_CONSTANTS: Tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

# Desplazamientos de rotación rho por posición (x, y) indexados como x + 5 * y
RHO_OFFSETS: Tuple[int, ...] = (
    0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
)


def _rotl64(value: int, shift: int) -> int:
    """Rotación circular izquierda de una palabra de 64 bits."""
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def keccak_f1600(state: List[int]) -> None:
    """Aplica in-place las 24 rondas de la permutación Keccak-f[1600] sobre 25 lanes de 64 bits."""
    for rc in ROUND_CONSTANTS:
        # 1. Paso theta: paridad de columnas
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x + 5 * y] ^= dx

        # 2. Pasos rho y pi: rotaciones por lane y permutación de coordenadas
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                new_x = y
                new_y = (2 * x + 3 * y) % 5
                b[new_x + 5 * new_y] = _rotl64(state[idx], RHO_OFFSETS[idx])

        # 3. Paso chi: única capa no lineal
        for y in range(5):
            row = 5 * y
            for x in range(5):
                state[row + x] = b[row + x] ^ (
                    ((~b[row + ((x + 1) % 5)]) & MASK64) & b[row + ((x + 2) % 5)]
                )

        # 4. Paso iota: ruptura de simetría mediante constante de ronda
        state[0] ^= rc


def _keccak_sponge(
    data: bytes,
    *,
    rate_bytes: int = RATE_BYTES_256,
    digest_bytes: int = DIGEST_BYTES_256,
    domain_suffix: int = 0x01,
) -> bytes:
    """Construcción de esponja Keccak genérica (absorción + relleno pad10*1 + extracción)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("La entrada para Keccak debe ser bytes o bytearray.")

    raw = bytes(data)
    state: List[int] = [0] * 25

    # Relleno pad10*1 con separador de dominio (0x01 Keccak, 0x06 SHA-3)
    rem = len(raw) % rate_bytes
    pad_len = rate_bytes - rem
    if pad_len == 1:
        padded = raw + bytes([domain_suffix | 0x80])
    else:
        padded = raw + bytes([domain_suffix]) + b"\x00" * (pad_len - 2) + b"\x80"

    # Fase de absorción (XOR bloque a bloque de rate_bytes = 136B = 17 lanes)
    lanes_per_block = rate_bytes // 8
    for offset in range(0, len(padded), rate_bytes):
        block = padded[offset : offset + rate_bytes]
        for i in range(lanes_per_block):
            lane = int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
            state[i] ^= lane
        keccak_f1600(state)

    # Fase de extracción (squeezing)
    out = bytearray()
    while len(out) < digest_bytes:
        for i in range(lanes_per_block):
            out.extend(state[i].to_bytes(8, "little"))
            if len(out) >= digest_bytes:
                break
        if len(out) < digest_bytes:
            keccak_f1600(state)

    return bytes(out[:digest_bytes])


def keccak256_pure(data: bytes) -> bytes:
    """Calcula Keccak-256 (estándar de Ethereum, dominio 0x01) en Python puro."""
    return _keccak_sponge(data, domain_suffix=0x01)


def sha3_256_pure(data: bytes) -> bytes:
    """Calcula SHA3-256 (estándar NIST FIPS 202, dominio 0x06) usando la misma esponja."""
    return _keccak_sponge(data, domain_suffix=0x06)
