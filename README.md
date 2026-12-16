# Ethereum — Variante A: Firmas, Direcciones y Transacciones EIP-1559

Proyecto de **Criptografía y Seguridad** que implementa desde cero en Python puro los pilares criptográficos de una cuenta y una transacción de Ethereum, los valida bit a bit contra la biblioteca estándar [`eth-account`](https://github.com/ethereum/eth-account) y demuestra ataques clásicos sobre ECDSA de forma completamente local (*offline*, sin conexión a nodos externos ni a la red de pruebas Sepolia).

---

## Protocolos implementados

1. **Curva elíptica `secp256k1` (`src/secp256k1.py`):**
   - Ecuación modular $y^2 \equiv x^3 + 7 \pmod p$ sobre un cuerpo primo de 256 bits.
   - Aritmética en **coordenadas afines** $(x, y)$ (`scalar_mult`) y optimización algebraica en **coordenadas proyectivas jacobianas** $(X, Y, Z)$ (`scalar_mult_jacobian`, donde $x = X/Z^2$, $y = Y/Z^3$).
   - Firma **ECDSA determinista** según **RFC 6979** (HMAC-SHA256) con normalización *low-s* (**EIP-2**, $s \le \lfloor n/2 \rfloor$).
   - Verificación directa (`ecdsa_verify`) y recuperación de clave pública (`ecrecover`).

2. **Esponja `Keccak-f[1600]` propia (`src/keccak.py`) y derivación de cuenta (`src/account.py`):**
   - Implementación completa en Python puro de las 24 rondas ($\theta, \rho, \pi, \chi, \iota$) de `Keccak-f[1600]` para **`Keccak-256`** (dominio `0x01`) y **`SHA3-256`** (dominio `0x06`), verificada contra `pycryptodome` y `hashlib.sha3_256`.
   - Generación segura de clave privada $1 \le d < n$ (`secrets`), clave pública sin comprimir de **64 bytes** (sin `0x04`), últimos 20 bytes de `Keccak-256(Q)` y checksum **EIP-55**.

3. **Serialización RLP (`src/rlp.py`):**
   - Codificador y decodificador **Recursive Length Prefix** (Ethereum Yellow Paper, Apéndice B) con validación canónica.

4. **Transacción EIP-1559 Tipo 2 (`src/transaction.py`):**
   - Envelope **EIP-2718**: `0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList])`.
   - `sighash = Keccak-256(payload_sin_firmar)`, `raw_transaction = 0x02 || RLP([...campos, y_parity, r, s])`, `tx_hash = Keccak-256(raw_transaction)`.
   - Recuperación del remitente sin campo `from` explícito mediante `ecrecover` y verificación directa con `ecdsa_verify`.

5. **Demostración de ataques ECDSA (`src/attacks.py`):**
   - Recuperación completa de la clave privada $d$ a partir de dos firmas que reutilizan el mismo nonce $k$ (motivando **RFC 6979**).
   - Construcción de firmas maleadas $(v \oplus 1, r, n - s)$ que cambian `tx_hash` sin conocer $d$, y demostración de cómo **EIP-2** las bloquea.

---

## Estructura del proyecto

```text
├── requirements.txt                                    # pycryptodome, eth-account, eth-keys, pytest
├── pytest.ini                                          # Configuración de pytest (pythonpath = .)
├── README.md                                           # Documentación, instalación y discusión técnica
├── main.py                                             # Demo paso a paso (cuenta, EIP-1559, ecrecover y comparativa 100 iters)
├── benchmark.py                                        # Benchmark timeit: Afín vs. Jacobiano vs. eth-account y Keccak-256
├── Implementacion_Sepolia.py                           # Script complementario de pruebas en la testnet Sepolia
├── Informe (Variante A).pdf                            # Informe del proyecto (Variante A)
├── Informe Proyecto.pdf                                # Informe técnico de resultados y análisis
├── Ethereum arquitectura y funcionamiento (2) (1).pdf  # Material/presentación sobre arquitectura y funcionamiento de Ethereum
├── cripto ethereum.pdf                                 # Material/presentación sobre criptografía en Ethereum
├── src/
│   ├── __init__.py
│   ├── secp256k1.py                                    # Afines + Jacobianas, RFC 6979 + EIP-2, verify, ecrecover
│   ├── keccak.py                                       # Esponja Keccak-f[1600] propia: Keccak-256 (0x01) y SHA3-256 (0x06)
│   ├── account.py                                      # Clave privada -> clave pública (64B) -> Keccak-256 -> EIP-55
│   ├── rlp.py                                          # Serialización y deserialización RLP canónica
│   ├── transaction.py                                  # Ciclo completo de transacción EIP-1559 (Tipo 2)
│   └── attacks.py                                      # Demo de ataques: reutilización de k y maleabilidad EIP-2
└── tests/
    └── test_vs_eth_account.py                          # Pruebas unitarias y comparación bit a bit contra eth-account
```

---

## Instalación y ejecución

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

- **Demo principal paso a paso (cuenta, firma EIP-1559, `ecrecover` y comparativa de 100 iteraciones):**
  ```bash
  python3 main.py
  ```
- **Benchmark comparativo con `timeit.repeat` (Afín vs. Jacobiano vs. `eth-account`, backend activo y `Keccak-256` 64 B / 300 B):**
  ```bash
  python3 benchmark.py
  ```
- **Demo de ataques ECDSA (reutilización de nonce `k` y maleabilidad EIP-2):**
  ```bash
  python3 -m src.attacks
  ```
- **Batería de pruebas automatizadas (`pytest`):**
  ```bash
  pytest -v
  ```

---

## Discusión criptográfica

### 1. `Keccak-256` (Ethereum) vs. `SHA3-256` (NIST FIPS 202)
Ethereum adoptó el diseño ganador del concurso SHA-3 antes de que el NIST finalizara FIPS 202. Como se observa en `src/keccak.py`, ambos ejecutan exactamente la misma permutación `Keccak-f[1600]` de 24 rondas con tasa $r = 1088$ bits y capacidad $c = 512$ bits; la única diferencia es el byte separador de dominio del relleno `pad10*1`: **`0x01`** en Keccak-256 frente a **`0x06`** en SHA3-256. Usar `hashlib.sha3_256` en Ethereum produciría direcciones y `tx_hash` completamente inválidos.

### 2. Reutilización de nonce $k$ y necesidad de RFC 6979
En ECDSA, $s \equiv k^{-1}(z + r \cdot d) \pmod n$. Si un firmante reutiliza el mismo $k$ en dos mensajes distintos ($z_1 \neq z_2$), ambas firmas comparten $r = (k \cdot G)_x \bmod n$, permitiendo a cualquier observador recuperar $k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n$ y luego la clave privada completa $d \equiv r^{-1}(s_1 k - z_1) \pmod n$ (ataque histórico de la PS3 y varias wallets móviles con PRNG defectuosos). **RFC 6979** elimina esta clase de fallo derivando $k$ de forma determinista con `HMAC-SHA256(d, z)`.

### 3. Maleabilidad de firmas $(r, n - s)$ y EIP-2
Como el punto opuesto $-R = (R_x, -R_y \bmod p)$ tiene la misma coordenada $x$, dada cualquier firma válida $(v, r, s)$ un tercero sin la clave privada puede fabricar $(v \oplus 1, r, n - s)$ que sigue satisfaciendo la ecuación ECDSA clásica y altera el `tx_hash = Keccak-256(raw_tx)`. **EIP-2** impone la restricción canónica $s \le \lfloor n / 2 \rfloor$, eliminando la ambigüedad.

### 4. Optimización algebraica: coordenadas afines vs. jacobianas
En coordenadas afines $(x, y)$, cada suma y cada doblado de puntos requiere un inverso modular (`pow(..., -1, P)`), acumulando ~384 inversiones por multiplicación escalar de 256 bits. Al trasladar la aritmética a **coordenadas jacobianas** $(X, Y, Z)$ con $x = X/Z^2$, $y = Y/Z^3$, todas las operaciones del bucle usan únicamente sumas y multiplicaciones modulares, reservando **un único inverso modular al final** (`from_jacobian`). El script `benchmark.py` reporta el mínimo de varias repeticiones (`timeit.repeat`), indica el backend activo en `eth-account` (`NativeECCBackend` en Python con coordenadas jacobianas o `CoinCurveECCBackend` en C/`libsecp256k1` si está instalado) y compara `src/keccak.py` frente a `pycryptodome` con entradas de 64 B y 300 B.

### 5. Ausencia del campo `from` y recuperación mediante `ecrecover`
Una transacción firmada de Ethereum no incluye el remitente: cada nodo recupera $Q = r^{-1}(s \cdot R - z \cdot G)$ mediante `ecrecover` y deriva `from` con `Keccak-256(Q)[-20:]`. La equivalencia exacta frente a `Account.recover_transaction` de `eth-account` confirma la interoperabilidad del formato sin necesidad de enviar transacciones a una red externa.

---
