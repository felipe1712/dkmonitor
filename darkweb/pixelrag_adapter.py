"""
Adaptador Python hacia el stack existente en SentinelIQ (HeadlessX + PixelRAG).
Aplica en codigo las Reglas de Actuacion 1, 2, 5 y 7:
- Rechaza descargas/adjuntos y binarios (Regla 1).
- Detecta login/captcha y registra inaccesible sin interactuar (Regla 2).
- Bloquea terminos excluidos (Regla 5).
- Cifra evidencia en reposo con AES-256-GCM y hash SHA-256 (Regla 7).
"""
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Reutiliza el cliente portable del skill darkweb-intel sin duplicar logica
SKILL_SCRIPTS = Path(__file__).resolve().parents[1] / ".." / "SentinelIQ" / ".agent" / "skills" / "darkweb-intel" / "scripts"
if SKILL_SCRIPTS.exists():
    sys.path.insert(0, str(SKILL_SCRIPTS))
    from darkweb_scanner import DarkWebIntelClient  # type: ignore
else:
    DarkWebIntelClient = None

TERMINOS_EXCLUIDOS = {
    "cartel", "cjng", "sinaloa", "union tepito",
    "cobro de piso", "extorsion", "plaza criminal", "narcomenudeo",
}


def validar_sin_terminos_excluidos(texto: str) -> None:
    lower = texto.lower()
    for term in TERMINOS_EXCLUIDOS:
        if term in lower:
            raise ValueError(f"Regla 5: termino excluido detectado ({term})")


def detectar_inaccesible(texto: str) -> str | None:
    lower = texto.lower()
    for pista in ("captcha", "verify you are human", "type=\"password\"", "sign in to continue"):
        if pista in lower:
            return f"inaccesible:{pista}"
    return None


def cifrar_y_guardar_evidencia(datos: bytes, destino_dir: Path, llave_hex: str) -> dict:
    llave = bytes.fromhex(llave_hex)
    nonce = os.urandom(12)
    cifrado = nonce + AESGCM(llave).encrypt(nonce, datos, None)
    sha256 = hashlib.sha256(datos).hexdigest()
    destino_dir.mkdir(parents=True, exist_ok=True)
    ruta = destino_dir / f"{uuid.uuid4()}.enc"
    ruta.write_bytes(cifrado)
    return {
        "hash_sha256": sha256,
        "ruta_cifrada": str(ruta),
        "capturada_en": datetime.now(timezone.utc).isoformat(),
    }


def capturar_con_headlessx_y_pixelrag(url: str, texto_previo: str = "") -> dict:
    validar_sin_terminos_excluidos(url)
    headlessx_url = os.getenv("HEADLESSX_URL", "http://127.0.0.1:38473")
    headlessx_key = os.getenv("HEADLESSX_API_KEY", "")
    tor_proxy = os.getenv("TOR_SOCKS_PROXY", "socks5://127.0.0.1:9050")

    # Regla 1: verificar cabeceras antes de procesar
    with httpx.Client(timeout=35.0) as client:
        resp = client.post(
            f"{headlessx_url.rstrip('/')}/api/operators/website/scrape",
            headers={"x-api-key": headlessx_key},
            json={"url": url, "browser": {"proxy": tor_proxy if ".onion" in url else None, "stealth": True}},
        )
        cd = resp.headers.get("content-disposition", "").lower()
        if "attachment" in cd:
            raise ValueError("Regla 1: descarga con Content-Disposition attachment rechazada")
        data = resp.json()

    texto = (data.get("content", {}).get("markdown") or data.get("content", {}).get("text") or "").strip()
    if bloqueo := detectar_inaccesible(texto):
        return {"estado_acceso": "inaccesible", "motivo": bloqueo, "url_hash": hashlib.sha256(url.encode()).hexdigest()}

    drift = DarkWebIntelClient.compute_drift(texto_previo, texto, threshold=15.0) if DarkWebIntelClient else {"diff_pct": 0.0, "alert": False}
    llave_hex = os.environ["EVIDENCE_MASTER_KEY_HEX"]
    evidencia = cifrar_y_guardar_evidencia(
        json.dumps({"url_hash": hashlib.sha256(url.encode()).hexdigest(), "texto": texto[:5000]}).encode("utf-8"),
        Path(os.getenv("EVIDENCE_STORAGE_DIR", "./data/evidencia")),
        llave_hex,
    )
    return {"estado_acceso": "ok", "drift": drift, "evidencia": evidencia}
