# Ethereum — Variante A: Firmas, Direcciones y Transacciones EIP-1559

Proyecto de **Criptografía y Seguridad** que implementa desde cero en Python puro los pilares criptográficos de una cuenta y una transacción de Ethereum, comparándolos bit a bit frente a la biblioteca estándar [`eth-account`](https://github.com/ethereum/eth-account).

## Protocolos implementados

1. **Curva elíptica `secp256k1` (`src/secp256k1.py`):**
   - Ecuación modular $y^2 \equiv x^3 + 7 \pmod p$ sobre un cuerpo primo de 256 bits.
   - Suma y doblado de puntos afines y multiplicación escalar $Q = d \cdot G$.
   - Firma **ECDSA determinista** según **RFC 6979** (HMAC-SHA256) para eliminar el riesgo de reutilización de nonces $k$.
   - Normalización *low-s* (**EIP-2**, $s \le \lfloor n/2 \rfloor$) para prevenir maleabilidad de firmas.
   - Verificación directa (`ecdsa_verify`) y recuperación de clave pública (`ecrecover`).

2. **Derivación de cuenta Ethereum (`src/account.py`):**
   - Generación criptográficamente segura de clave privada $1 \le d < n$ con `secrets`.
   - Serialización de la clave pública $Q = (Q_x, Q_y)$ en **64 bytes** sin comprimir y sin prefijo `0x04`.
   - Hashing con **Keccak-256** (padding `0x01`, distinto de NIST `SHA3-256` que usa `0x06`), toma de los últimos 20 bytes y aplicación del checksum **EIP-55**.

3. **Serialización RLP (`src/rlp.py`):**
   - Codificador y decodificador **Recursive Length Prefix** (Ethereum Yellow Paper, Apéndice B) con validación canónica para enteros, cadenas de bytes y listas anidadas.

4. **Transacción EIP-1559 Tipo 2 (`src/transaction.py`):**
   - Envelope **EIP-2718**: `0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList])`.
   - `sighash = Keccak-256(payload_sin_firmar)`.
   - `raw_transaction = 0x02 || RLP([...campos, y_parity, r, s])` y `tx_hash = Keccak-256(raw_transaction)`.
   - Verificación y recuperación del remitente sin campo `from` explícito mediante `ecrecover`.

## Estructura del proyecto

```text
.
├── requirements.txt             # pycryptodome, eth-account, pytest
├── README.md                    # Documentación, instalación y ejecución
├── main.py                      # Demo paso a paso y benchmark contra eth-account
├── src/
│   ├── __init__.py
│   ├── secp256k1.py             # Curva secp256k1, d·G, ECDSA (RFC 6979 + EIP-2), verify, ecrecover
│   ├── account.py               # Clave privada -> clave pública (64B) -> Keccak-256 -> EIP-55
│   ├── rlp.py                   # Serialización y deserialización RLP canónica
│   └── transaction.py           # Ciclo completo de transacción EIP-1559 (Tipo 2)
└── tests/
    └── test_vs_eth_account.py   # Pruebas bit a bit contra eth-account
```

## Instalación

Se recomienda usar un entorno virtual de Python:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Ejecución

### Demo interactiva en consola + benchmark

```bash
python3 main.py
```

### Batería de pruebas con `pytest`

```bash
pytest -v
```

## Siguiente paso (Sepolia)

El `raw_transaction` producido por `sign_transaction` es 100 % idéntico al de `eth-account`, por lo que puede enviarse directamente a un nodo de **Sepolia** (`chain_id = 11155111`) mediante `eth_sendRawTransaction` sobre JSON-RPC.
