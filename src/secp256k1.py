"""Implementación en Python puro de la curva elíptica secp256k1 y ECDSA para Ethereum.

Incluye:
- Aritmética modular de puntos sobre y^2 = x^3 + 7 (mod p).
- Multiplicación escalar Q = d * G.
- Firma ECDSA determinista según RFC 6979 (HMAC-SHA256) con normalización low-s (EIP-2).
- Verificación ECDSA directa (ecdsa_verify).
- Recuperación de clave pública a partir de una firma (ecrecover).
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Iterator, Optional, Tuple

# Parámetros de dominio estándar de secp256k1 (SEC 2 v2, sección 2.4.1)
P: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A: int = 0
B: int = 7

GX: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G: Tuple[int, int] = (GX, GY)

# Orden del subgrupo generado por G
N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N: int = N // 2  # Umbral EIP-2 para firmas canónicas (s <= N // 2)

# Un punto afín es (x, y); el punto en el infinito (elemento neutro) se representa con None.
Point = Optional[Tuple[int, int]]


def is_on_curve(point: Point) -> bool:
    """Verifica si un punto pertenece a secp256k1: y^2 == x^3 + 7 (mod p)."""
    if point is None:
        return True
    x, y = point
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_neg(point: Point) -> Point:
    """Devuelve el inverso aditivo -P = (x, -y mod p)."""
    if point is None:
        return None
    x, y = point
    return (x, (-y) % P)


def point_double(point: Point) -> Point:
    """Doblado de un punto P + P sobre secp256k1 (donde a = 0)."""
    if point is None:
        return None
    x, y = point
    if y == 0:
        return None

    # Pendiente de la tangente: m = (3*x^2 + a) / (2*y) mod p
    slope = (3 * x * x) * pow(2 * y, -1, P) % P
    x3 = (slope * slope - 2 * x) % P
    y3 = (slope * (x - x3) - y) % P
    return (x3, y3)


def point_add(p1: Point, p2: Point) -> Point:
    """Suma de dos puntos P1 + P2 sobre secp256k1 en coordenadas afines."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2:
        if (y1 + y2) % P == 0:
            # P + (-P) = O (punto en el infinito)
            return None
        return point_double(p1)

    slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k: int, point: Point = G) -> Point:
    """Calcula k * P mediante el algoritmo binario double-and-add."""
    if point is None:
        return None

    k_mod = k % N
    if k_mod == 0:
        return None

    result: Point = None
    addend: Point = point

    while k_mod > 0:
        if k_mod & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k_mod >>= 1

    return result


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _int2octets(value: int) -> bytes:
    """Codifica un entero en exactamente 32 bytes big-endian (RFC 6979, sec. 2.3.3)."""
    return value.to_bytes(32, "big")


def _bits2octets(digest: bytes) -> bytes:
    """Convierte un hash de 32 bytes a un entero reducido módulo N en 32 bytes (RFC 6979, sec. 2.3.4)."""
    z1 = int.from_bytes(digest, "big")
    z2 = z1 - N if z1 >= N else z1
    return _int2octets(z2)


def rfc6979_generate_k(private_key_int: int, msg_hash: bytes) -> Iterator[int]:
    """Genera candidatos deterministas de nonce k según RFC 6979 con HMAC-SHA256.

    Produce exactamente los mismos nonces que libsecp256k1 / eth-account.
    """
    if not (1 <= private_key_int < N):
        raise ValueError("La clave privada debe cumplir 1 <= d < N.")
    if len(msg_hash) != 32:
        raise ValueError("El hash del mensaje debe tener exactamente 32 bytes.")

    x_octets = _int2octets(private_key_int)
    h1_octets = _bits2octets(msg_hash)

    # Pasos b y c de RFC 6979 (sección 3.2)
    v = b"\x01" * 32
    k = b"\x00" * 32

    # Pasos d y e
    k = _hmac_sha256(k, v + b"\x00" + x_octets + h1_octets)
    v = _hmac_sha256(k, v)

    # Pasos f y g
    k = _hmac_sha256(k, v + b"\x01" + x_octets + h1_octets)
    v = _hmac_sha256(k, v)

    # Paso h: generar candidatos k en [1, N - 1]
    while True:
        v = _hmac_sha256(k, v)
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            yield candidate
        # Si el candidato fue rechazado (fuera de rango o r == 0 / s == 0), actualizar K y V
        k = _hmac_sha256(k, v + b"\x00")
        v = _hmac_sha256(k, v)


def ecdsa_sign(msg_hash: bytes, private_key_int: int) -> Tuple[int, int, int]:
    """Firma un hash de 32 bytes con ECDSA determinista (RFC 6979 + EIP-2 low-s).

    Devuelve (v, r, s) donde v es y_parity en {0, 1}.
    """
    if not (1 <= private_key_int < N):
        raise ValueError("La clave privada debe cumplir 1 <= d < N.")
    if len(msg_hash) != 32:
        raise ValueError("El hash del mensaje debe tener exactamente 32 bytes.")

    z = int.from_bytes(msg_hash, "big")

    for k in rfc6979_generate_k(private_key_int, msg_hash):
        r_point = scalar_mult(k, G)
        if r_point is None:
            continue

        rx, ry = r_point
        r = rx % N
        if r == 0:
            continue

        s = (pow(k, -1, N) * (z + r * private_key_int)) % N
        if s == 0:
            continue

        # Paridad de R_y (en secp256k1 rx >= N tiene probabilidad ~2^-128)
        v = ry & 1

        # Normalización EIP-2 (low-s): evita maleabilidad de firmas
        if s > HALF_N:
            s = N - s
            v ^= 1

        return (v, r, s)

    raise RuntimeError("No se pudo generar una firma ECDSA válida.")


def ecdsa_verify(
    msg_hash: bytes,
    r: int,
    s: int,
    public_key_point: Point,
    *,
    enforce_low_s: bool = True,
) -> bool:
    """Verifica directamente una firma ECDSA (r, s) contra una clave pública Q."""
    if len(msg_hash) != 32:
        return False
    if public_key_point is None or not is_on_curve(public_key_point):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    if enforce_low_s and s > HALF_N:
        return False

    z = int.from_bytes(msg_hash, "big")
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N

    r_prime = point_add(scalar_mult(u1, G), scalar_mult(u2, public_key_point))
    if r_prime is None:
        return False

    return (r_prime[0] % N) == r


def ecrecover(
    msg_hash: bytes,
    v: int,
    r: int,
    s: int,
    *,
    enforce_low_s: bool = True,
) -> Tuple[int, int]:
    """Recupera el punto de clave pública Q = (Qx, Qy) a partir de (msg_hash, v, r, s).

    Acepta v como y_parity en {0, 1} (EIP-1559/2930) o en {27, 28} (formato legacy).
    """
    if len(msg_hash) != 32:
        raise ValueError("El hash del mensaje debe tener exactamente 32 bytes.")

    if v in (27, 28):
        y_parity = v - 27
    elif v in (0, 1):
        y_parity = v
    else:
        raise ValueError(f"Valor de v inválido para ecrecover: {v}. Esperado 0, 1, 27 o 28.")

    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("Los componentes r y s deben cumplir 1 <= r, s < N.")
    if enforce_low_s and s > HALF_N:
        raise ValueError("La firma no cumple EIP-2 (s > N // 2).")

    # Reconstruir R = (x, y) con x = r sobre y^2 = x^3 + 7 (mod p)
    x = r
    y_squared = (pow(x, 3, P) + B) % P
    # Como P == 3 (mod 4), la raíz cuadrada modular es y_squared^((P + 1) / 4) mod P
    y = pow(y_squared, (P + 1) // 4, P)
    if (y * y) % P != y_squared:
        raise ValueError("El valor r no corresponde a una coordenada x válida en secp256k1.")

    if (y & 1) != y_parity:
        y = P - y

    r_point = (x, y)

    # Fórmula de recuperación: Q = r^-1 * (s * R - z * G)
    z = int.from_bytes(msg_hash, "big")
    r_inv = pow(r, -1, N)
    u1 = (-z * r_inv) % N
    u2 = (s * r_inv) % N

    q_point = point_add(scalar_mult(u1, G), scalar_mult(u2, r_point))
    if q_point is None or not is_on_curve(q_point):
        raise ValueError("No se pudo recuperar una clave pública válida.")

    return q_point
