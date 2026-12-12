"""Serialización y deserialización RLP (Recursive Length Prefix) según el Yellow Paper de Ethereum.

Reglas principales (Apéndice B):
- Entero 0 se codifica como cadena vacía b"" -> 0x80.
- Entero positivo se codifica en big-endian mínimo (sin ceros a la izquierda).
- Un único byte en [0x00, 0x7f] se codifica como sí mismo.
- Cadena de 0 a 55 bytes: prefijo (0x80 + len) seguido de los bytes.
- Cadena > 55 bytes: prefijo (0xb7 + len(len_bytes)) + len_bytes + bytes.
- Lista cuyo payload codificado mide 0 a 55 bytes: prefijo (0xc0 + len) + payload.
- Lista cuyo payload codificado mide > 55 bytes: prefijo (0xf7 + len(len_bytes)) + len_bytes + payload.
"""

from __future__ import annotations

from typing import Any, List, Sequence, Tuple, Union

RLPInput = Union[int, bytes, bytearray, Sequence[Any]]
RLPDecoded = Union[bytes, List[Any]]


def int_to_min_bytes(value: int) -> bytes:
    """Convierte un entero no negativo a bytes big-endian mínimos (0 -> b'')."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("Se esperaba un entero (int) no booleano.")
    if value < 0:
        raise ValueError("RLP no admite enteros negativos.")
    if value == 0:
        return b""
    byte_length = (value.bit_length() + 7) // 8
    return value.to_bytes(byte_length, "big")


def bytes_to_int(data: bytes) -> int:
    """Convierte bytes RLP canónicos a entero no negativo (rechaza ceros a la izquierda)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Se esperaban bytes para decodificar un entero RLP.")
    if len(data) == 0:
        return 0
    if data[0] == 0:
        raise ValueError("Entero RLP no canónico: contiene ceros a la izquierda.")
    return int.from_bytes(data, "big")


def _encode_length(length: int, offset: int) -> bytes:
    """Codifica el prefijo de longitud para cadenas (offset=0x80) o listas (offset=0xc0)."""
    if length < 56:
        return bytes([offset + length])
    len_bytes = int_to_min_bytes(length)
    return bytes([offset + 55 + len(len_bytes)]) + len_bytes


def rlp_encode(item: RLPInput) -> bytes:
    """Codifica recursivamente enteros, bytes o listas/tuplas en formato RLP."""
    if isinstance(item, bool):
        raise TypeError("Los booleanos deben convertirse explícitamente a int o bytes antes de RLP.")

    if isinstance(item, int):
        return rlp_encode(int_to_min_bytes(item))

    if isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        return _encode_length(len(raw), 0x80) + raw

    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(elem) for elem in item)
        return _encode_length(len(payload), 0xC0) + payload

    raise TypeError(f"Tipo no soportado por RLP: {type(item).__name__}")


def _decode_item(data: bytes, offset: int) -> Tuple[RLPDecoded, int]:
    """Decodifica un elemento RLP a partir de offset y devuelve (valor, nuevo_offset)."""
    if offset >= len(data):
        raise ValueError("Datos RLP truncados inesperadamente.")

    prefix = data[offset]

    # 1. Byte único en [0x00, 0x7f]
    if prefix < 0x80:
        return data[offset : offset + 1], offset + 1

    # 2. Cadena corta de 0 a 55 bytes: [0x80, 0xb7]
    if prefix <= 0xB7:
        str_len = prefix - 0x80
        start = offset + 1
        end = start + str_len
        if end > len(data):
            raise ValueError("Cadena RLP corta truncada.")
        raw = data[start:end]
        if str_len == 1 and raw[0] < 0x80:
            raise ValueError("Codificación RLP no canónica: byte < 0x80 con prefijo 0x81.")
        return raw, end

    # 3. Cadena larga (> 55 bytes): [0xb8, 0xbf]
    if prefix <= 0xBF:
        len_of_len = prefix - 0xB7
        len_start = offset + 1
        len_end = len_start + len_of_len
        if len_end > len(data):
            raise ValueError("Longitud de cadena RLP larga truncada.")
        str_len = bytes_to_int(data[len_start:len_end])
        if str_len < 56:
            raise ValueError("Codificación RLP no canónica: cadena < 56 bytes usando prefijo largo.")
        end = len_end + str_len
        if end > len(data):
            raise ValueError("Cuerpo de cadena RLP larga truncado.")
        return data[len_end:end], end

    # 4. Lista corta (payload 0 a 55 bytes): [0xc0, 0xf7]
    if prefix <= 0xF7:
        payload_len = prefix - 0xC0
        start = offset + 1
        end = start + payload_len
        if end > len(data):
            raise ValueError("Lista RLP corta truncada.")
        return _decode_list_items(data, start, end), end

    # 5. Lista larga (payload > 55 bytes): [0xf8, 0xff]
    len_of_len = prefix - 0xF7
    len_start = offset + 1
    len_end = len_start + len_of_len
    if len_end > len(data):
        raise ValueError("Longitud de lista RLP larga truncada.")
    payload_len = bytes_to_int(data[len_start:len_end])
    if payload_len < 56:
        raise ValueError("Codificación RLP no canónica: lista < 56 bytes usando prefijo largo.")
    end = len_end + payload_len
    if end > len(data):
        raise ValueError("Cuerpo de lista RLP larga truncado.")
    return _decode_list_items(data, len_end, end), end


def _decode_list_items(data: bytes, start: int, end: int) -> List[RLPDecoded]:
    items: List[RLPDecoded] = []
    pos = start
    while pos < end:
        item, pos = _decode_item(data, pos)
        items.append(item)
    if pos != end:
        raise ValueError("Desalineación al decodificar los elementos de una lista RLP.")
    return items


def rlp_decode(data: bytes) -> RLPDecoded:
    """Decodifica un buffer RLP completo verificando forma canónica y ausencia de bytes sobrantes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("rlp_decode requiere bytes o bytearray.")
    raw = bytes(data)
    if len(raw) == 0:
        raise ValueError("No se puede decodificar un buffer RLP vacío.")

    decoded, consumed = _decode_item(raw, 0)
    if consumed != len(raw):
        raise ValueError(
            f"Bytes sobrantes tras decodificar RLP: consumidos {consumed} de {len(raw)}."
        )
    return decoded
