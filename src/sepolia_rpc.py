"""Auditor forense de solo lectura para bloques reales de Ethereum Sepolia usando urllib.

Demuestra interoperabilidad real entre nuestra implementación en Python puro y clientes
de Ethereum en producción/testnet sin requerir claves privadas ni fondos de faucet:
1. Descarga un bloque real de Sepolia vía JSON-RPC (eth_getBlockByNumber).
2. Filtra transacciones EIP-1559 (Tipo 0x2) enviadas por usuarios reales.
3. Reconstruye raw_transaction = 0x02 || RLP([...campos, v, r, s]) con nuestro src/rlp.py.
4. Verifica que Keccak-256(raw_transaction) == tx["hash"] reportado por el nodo.
5. Verifica la firma y recupera el remitente con nuestro ecrecover + ecdsa_verify,
   comprobando que coincide exactamente con tx["from"].
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from src.account import keccak256, to_checksum_address
from src.rlp import rlp_encode
from src.transaction import (
    EIP1559_PREFIX,
    EIP1559Transaction,
    verify_transaction,
)

SEPOLIA_CHAIN_ID: int = 11155111

DEFAULT_SEPOLIA_RPC_URLS: Tuple[str, ...] = (
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://sepolia.drpc.org",
    "https://1rpc.io/sepolia",
)


def _parse_hex_int(value: Union[str, int, None], default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    return int(value, 16)


def rpc_call(
    method: str,
    params: Sequence[Any],
    *,
    rpc_url: str,
    timeout: float = 15.0,
) -> Any:
    """Ejecuta una llamada JSON-RPC 2.0 de solo lectura usando únicamente urllib."""
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": list(params),
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "eth-variante-a-auditor/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except urllib.error.URLError as exc:
        raise ConnectionError(f"No se pudo conectar al RPC {rpc_url}: {exc}") from exc

    parsed = json.loads(body)
    if "error" in parsed and parsed["error"] is not None:
        raise RuntimeError(f"Error JSON-RPC en {method}: {parsed['error']}")
    return parsed.get("result")


def get_block_by_number(
    block_tag: Union[str, int] = "latest",
    *,
    rpc_url: Optional[str] = None,
    full_transactions: bool = True,
    timeout: float = 15.0,
) -> Tuple[Dict[str, Any], str]:
    """Obtiene un bloque de Sepolia. Si rpc_url es None, intenta SEPOLIA_RPC_URL o los públicos."""
    tag = hex(block_tag) if isinstance(block_tag, int) else block_tag

    if rpc_url:
        urls: Sequence[str] = (rpc_url,)
    elif os.environ.get("SEPOLIA_RPC_URL"):
        urls = (os.environ["SEPOLIA_RPC_URL"],)
    else:
        urls = DEFAULT_SEPOLIA_RPC_URLS

    last_error: Optional[Exception] = None
    for url in urls:
        try:
            block = rpc_call(
                "eth_getBlockByNumber",
                [tag, full_transactions],
                rpc_url=url,
                timeout=timeout,
            )
            if isinstance(block, dict):
                return block, url
            last_error = RuntimeError(f"Respuesta inesperada de {url}: bloque vacío ({block!r}).")
        except (ConnectionError, RuntimeError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = exc

    raise ConnectionError(
        f"No fue posible obtener el bloque {tag!r} desde ningún RPC de Sepolia. Último error: {last_error}"
    )


def reconstruct_eip1559_from_rpc_tx(
    rpc_tx: Dict[str, Any],
    *,
    default_chain_id: int = SEPOLIA_CHAIN_ID,
) -> Tuple[EIP1559Transaction, int, int, int, bytes]:
    """Reconstruye (EIP1559Transaction, v, r, s, raw_transaction) desde el JSON de un nodo RPC."""
    tx_type = _parse_hex_int(rpc_tx.get("type"), default=-1)
    if tx_type != 2:
        raise ValueError(f"Se esperaba transacción Tipo 2 (EIP-1559), recibido tipo {tx_type}.")

    chain_id = _parse_hex_int(rpc_tx.get("chainId"), default=default_chain_id)
    nonce = _parse_hex_int(rpc_tx.get("nonce"))
    max_prio = _parse_hex_int(rpc_tx.get("maxPriorityFeePerGas"))
    max_fee = _parse_hex_int(rpc_tx.get("maxFeePerGas"))
    gas = _parse_hex_int(rpc_tx.get("gas"))
    to_addr = rpc_tx.get("to") or None
    value = _parse_hex_int(rpc_tx.get("value"))
    data_hex = rpc_tx.get("input", rpc_tx.get("data", "0x"))
    access_list = rpc_tx.get("accessList") or ()

    # Los nodos modernos devuelven yParity; otros devuelven v en {0x0, 0x1}
    raw_v = rpc_tx.get("yParity") if rpc_tx.get("yParity") is not None else rpc_tx.get("v")
    y_parity = _parse_hex_int(raw_v)
    r = _parse_hex_int(rpc_tx["r"])
    s = _parse_hex_int(rpc_tx["s"])

    tx = EIP1559Transaction(
        chain_id=chain_id,
        nonce=nonce,
        max_priority_fee_per_gas=max_prio,
        max_fee_per_gas=max_fee,
        gas=gas,
        to=to_addr,
        value=value,
        data=data_hex,
        access_list=access_list,
    )

    raw_tx = EIP1559_PREFIX + rlp_encode(tx.to_rlp_list() + [y_parity, r, s])
    return tx, y_parity, r, s, raw_tx


@dataclass(frozen=True)
class TxAuditResult:
    """Resultado de auditoría criptográfica de una transacción real de un bloque."""

    tx_hash_rpc: str
    tx_hash_computed: str
    hash_matches: bool
    sender_rpc: str
    sender_recovered: Optional[str]
    signature_valid: bool
    sender_matches: bool

    @property
    def passed(self) -> bool:
        return self.hash_matches and self.signature_valid and self.sender_matches


@dataclass(frozen=True)
class BlockAuditReport:
    """Resumen de auditoría forense sobre las transacciones EIP-1559 de un bloque."""

    block_number: int
    block_hash: str
    rpc_url: str
    total_transactions: int
    eip1559_found: int
    results: Tuple[TxAuditResult, ...]

    @property
    def all_passed(self) -> bool:
        return len(self.results) > 0 and all(item.passed for item in self.results)


def audit_block(
    block: Dict[str, Any],
    *,
    rpc_url: str = "offline-fixture",
    max_txs: int = 10,
    default_chain_id: int = SEPOLIA_CHAIN_ID,
    use_jacobian: bool = True,
) -> BlockAuditReport:
    """Audita hasta max_txs transacciones EIP-1559 de un bloque usando nuestra implementación pura."""
    block_number = _parse_hex_int(block.get("number"))
    block_hash = str(block.get("hash", ""))
    all_txs = block.get("transactions") or []

    eip1559_txs = [
        tx for tx in all_txs if isinstance(tx, dict) and _parse_hex_int(tx.get("type"), -1) == 2
    ]

    results: List[TxAuditResult] = []
    for rpc_tx in eip1559_txs[:max_txs]:
        _, _, _, _, raw_tx = reconstruct_eip1559_from_rpc_tx(
            rpc_tx, default_chain_id=default_chain_id
        )
        tx_hash_rpc = str(rpc_tx["hash"]).lower()
        tx_hash_computed = "0x" + keccak256(raw_tx).hex()
        hash_matches = tx_hash_computed == tx_hash_rpc

        sender_rpc = to_checksum_address(str(rpc_tx["from"]))
        signature_valid, sender_recovered = verify_transaction(
            raw_tx,
            expected_sender=sender_rpc,
            use_jacobian=use_jacobian,
        )
        sender_matches = sender_recovered == sender_rpc

        results.append(
            TxAuditResult(
                tx_hash_rpc=tx_hash_rpc,
                tx_hash_computed=tx_hash_computed,
                hash_matches=hash_matches,
                sender_rpc=sender_rpc,
                sender_recovered=sender_recovered,
                signature_valid=signature_valid,
                sender_matches=sender_matches,
            )
        )

    return BlockAuditReport(
        block_number=block_number,
        block_hash=block_hash,
        rpc_url=rpc_url,
        total_transactions=len(all_txs),
        eip1559_found=len(eip1559_txs),
        results=tuple(results),
    )


def audit_latest_sepolia_block(
    *,
    rpc_url: Optional[str] = None,
    max_txs: int = 5,
    timeout: float = 15.0,
) -> BlockAuditReport:
    """Descarga el último bloque real de Sepolia y audita sus transacciones EIP-1559."""
    block, used_url = get_block_by_number(
        "latest", rpc_url=rpc_url, full_transactions=True, timeout=timeout
    )
    return audit_block(block, rpc_url=used_url, max_txs=max_txs, default_chain_id=SEPOLIA_CHAIN_ID)


def format_audit_report(report: BlockAuditReport) -> str:
    """Formatea un BlockAuditReport para mostrarlo limpio en consola."""
    lines = [
        "=" * 78,
        "AUDITORÍA FORENSE EN VIVO — Bloque real de Sepolia (solo lectura)",
        "=" * 78,
        f"RPC utilizado              : {report.rpc_url}",
        f"Bloque #                   : {report.block_number}",
        f"Hash del bloque            : {report.block_hash}",
        f"Transacciones en el bloque : {report.total_transactions} (EIP-1559 Tipo 2: {report.eip1559_found})",
        f"Transacciones auditadas    : {len(report.results)}",
        "-" * 78,
    ]
    for idx, res in enumerate(report.results, start=1):
        status = "OK" if res.passed else "FALLO"
        lines.append(
            f"[{idx:02d}] {status} | tx={res.tx_hash_rpc[:18]}... | "
            f"RLP+Keccak={'OK' if res.hash_matches else 'NO'} | "
            f"ecrecover={res.sender_recovered}"
        )
    lines.append("-" * 78)
    lines.append(
        f"Resultado global           : {'100% VERIFICADO' if report.all_passed else 'CON DISCREPANCIAS O SIN TX TIPO 2'}"
    )
    return "\n".join(lines)


if __name__ == "__main__":
    audit_report = audit_latest_sepolia_block(max_txs=5)
    print(format_audit_report(audit_report))
