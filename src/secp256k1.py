"""Implementación en Python puro de la curva elíptica secp256k1 y ECDSA para Ethereum.

Incluye:
- Aritmética modular de puntos sobre y^2 = x^3 + 7 (mod p) en coordenadas afines (x, y).
- Optimización algebraica en coordenadas proyectivas jacobianas (X, Y, Z) donde
  x = X / Z^2, y = Y / Z^3, reduciendo ~384 inversos modulares a 1 solo inverso al final.
- Multiplicación escalar Q = d * G (scalar_mult afín y scalar_mult_jacobian).
- Firma ECDSA determinista según RFC 6979 (HMAC-SHA256) con normalización low-s (EIP-2).
- Verificación ECDSA directa (ecdsa_verify) y recuperación de clave pública (ecrecover).

NOTA DE SEGURIDAD:
Esta implementación tiene fines estrictamente educativos y NO es de tiempo constante;
es vulnerable a ataques de canal lateral (timing / caché). No usar con claves reales.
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

# Punto afín: (x, y); el punto en el infinito (elemento neutro) se representa con None.
Point = Optional[Tuple[int, int]]
# Punto jacobiano: (X, Y, Z) tal que x = X / Z^2 (mod p), y = Y / Z^3 (mod p); infinito si Z == 0.
JacobianPoint = Tuple[int, int, int]
JACOBIAN_INFINITY: JacobianPoint = (0, 1, 0)


# ======================================================================
# 1. Aritmética en coordenadas afines (x, y)
# ======================================================================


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
    """Doblado de un punto P + P sobre secp256k1 (donde a = 0) en coordenadas afines."""
    if point is None:
        return None
    x, y = point
    if y == 0:
        return None

    # Pendiente de la tangente: m = (3*x^2 + a) / (2*y) mod p (requiere 1 inverso modular)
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
    """Calcula k * P en coordenadas afines (double-and-add; ~384 inversos modulares para 256 bits)."""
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


# ======================================================================
# 2. Optimización algebraica: coordenadas jacobianas (X, Y, Z)
# ======================================================================


def to_jacobian(point: Point) -> JacobianPoint:
    """Convierte un punto afín (x, y) a coordenadas jacobianas (x, y, 1)."""
    if point is None:
        return JACOBIAN_INFINITY
    return (point[0], point[1], 1)


def from_jacobian(point: JacobianPoint) -> Point:
    """Convierte un punto jacobiano (X, Y, Z) a afín (X / Z^2, Y / Z^3) con 1 inverso modular."""
    x, y, z = point
    if z == 0:
        return None
    z_inv = pow(z, -1, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def jacobian_double(point: JacobianPoint) -> JacobianPoint:
    """Doblado en coordenadas jacobianas para curva y^2 = x^3 + b (a = 0), sin inversos modulares."""
    x, y, z = point
    if z == 0 or y == 0:
        return JACOBIAN_INFINITY

    y2 = (y * y) % P
    s = (4 * x * y2) % P
    m = (3 * x * x) % P  # Como a = 0 en secp256k1, se omite el término a * z^4
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y2 * y2) % P
    z3 = (2 * y * z) % P
    return (x3, y3, z3)


def jacobian_add(p1: JacobianPoint, p2: JacobianPoint) -> JacobianPoint:
    """Suma de dos puntos en coordenadas jacobianas sin inversos modulares."""
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1

    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P

    if u1 == u2:
        if s1 != s2:
            return JACOBIAN_INFINITY
        return jacobian_double(p1)

    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = (h * h) % P
    h3 = (h2 * h) % P
    u1h2 = (u1 * h2) % P

    x3 = (r * r - h3 - 2 * u1h2) % P
    y3 = (r * (u1h2 - x3) - s1 * h3) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def scalar_mult_jacobian(k: int, point: Point = G) -> Point:
    """Calcula k * P en coordenadas jacobianas: 0 inversos en el bucle y 1 solo inverso al final."""
    if point is None:
        return None

    k_mod = k % N
    if k_mod == 0:
        return None

    result: JacobianPoint = JACOBIAN_INFINITY
    addend: JacobianPoint = to_jacobian(point)

    while k_mod > 0:
        if k_mod & 1:
            result = jacobian_add(result, addend)
        addend = jacobian_double(addend)
        k_mod >>= 1

    return from_jacobian(result)


def _mult(k: int, point: Point, use_jacobian: bool) -> Point:
    return scalar_mult_jacobian(k, point) if use_jacobian else scalar_mult(k, point)


# ======================================================================
# 3. ECDSA determinista (RFC 6979 + EIP-2), verificación y ecrecover
# ======================================================================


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


def ecdsa_sign(
    msg_hash: bytes,
    private_key_int: int,
    *,
    use_jacobian: bool = False,
) -> Tuple[int, int, int]:
    """Firma un hash de 32 bytes con ECDSA determinista (RFC 6979 + EIP-2 low-s).

    Devuelve (v, r, s) donde v es y_parity en {0, 1}.
    """
    if not (1 <= private_key_int < N):
        raise ValueError("La clave privada debe cumplir 1 <= d < N.")
    if len(msg_hash) != 32:
        raise ValueError("El hash del mensaje debe tener exactamente 32 bytes.")

    z = int.from_bytes(msg_hash, "big")

    for k in rfc6979_generate_k(private_key_int, msg_hash):
        r_point = _mult(k, G, use_jacobian)
        if r_point is None:
            continue

        rx, ry = r_point
        r = rx % N
        if r == 0:
            continue

        s = (pow(k, -1, N) * (z + r * private_key_int)) % N
        if s == 0:
            continue

        # Paridad de R_y (en secp256k1 el desbordamiento rx >= N ocurre con prob. ~2^-128)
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
    use_jacobian: bool = False,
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

    r_prime = point_add(_mult(u1, G, use_jacobian), _mult(u2, public_key_point, use_jacobian))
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
    use_jacobian: bool = False,
) -> Tuple[int, int]:
    """Recupera el punto de clave pública Q = (Qx, Qy) a partir de (msg_hash, v, r, s).

    Acepta v como y_parity en {0, 1} (EIP-1559/2930) o en {27, 28} (formato legacy).

    Limitación documentada:
    No contempla el caso de desbordamiento R.x = r + N (cuando N <= R.x < P,
    asociado a IDs de recuperación 2 y 3). En secp256k1 su probabilidad es
    (P - N) / P ~= 2^-128 y el protocolo de Ethereum (incluido EIP-1559) tampoco
    lo admite porque y_parity solo permite {0, 1}.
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
    # (asume R.x < N; el caso R.x = r + N tiene prob. ~2^-128 y Ethereum no lo admite)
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

    q_point = point_add(_mult(u1, G, use_jacobian), _mult(u2, r_point, use_jacobian))
    if q_point is None or not is_on_curve(q_point):
        raise ValueError("No se pudo recuperar una clave pública válida.")

    return q_point
