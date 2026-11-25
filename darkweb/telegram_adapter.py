"""
Adaptador de Telegram en modo SOLO LECTURA (Reglas 1 y 2).
No descarga archivos multimedia ni documentos adjuntos; solo lee texto visible
de canales publicos autorizados y registra en senales.senal.
"""
import hashlib
import os
from datetime import datetime, timezone

from pixelrag_adapter import validar_sin_terminos_excluidos


async def leer_canal_solo_lectura(canal: str, limite: int = 20) -> list[dict]:
    api_id = os.getenv("TELEGRAM_API_ID")
    api_hash = os.getenv("TELEGRAM_API_HASH")
    if not api_id or not api_hash:
        return []

    from telethon import TelegramClient  # import diferido para no requerir sesion en pruebas

    mensajes = []
    async with TelegramClient("monitor_ro_session", int(api_id), api_hash) as client:
        async for msg in client.iter_messages(canal, limit=limite):
            # Regla 1: ignorar/no descargar archivos, bases ni muestras adjuntas
            if not msg.message:
                continue
            try:
                validar_sin_terminos_excluidos(msg.message)
            except ValueError:
                continue
            mensajes.append({
                "fuente": "telegram_ro",
                "url_onion_hash": hashlib.sha256(f"tg:{canal}:{msg.id}".encode()).hexdigest(),
                "titulo": msg.message[:140],
                "detectada_en": (msg.date or datetime.now(timezone.utc)).isoformat(),
            })
    return mensajes
