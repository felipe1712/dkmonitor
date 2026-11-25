use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Calcula SHA-256 en hexadecimal de un bloque de bytes.
pub fn hash_sha256_hex(datos: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(datos);
    hex::encode(hasher.finalize())
}

/// Cifra bytes de evidencia (captura/texto) con AES-256-GCM (Regla 7).
/// Formato de salida: 12 bytes de nonce + ciphertext.
pub fn cifrar_evidencia(datos: &[u8], llave_hex: &str) -> Result<Vec<u8>> {
    let llave = decodificar_llave(llave_hex)?;
    let cipher = Aes256Gcm::new_from_slice(&llave).context("Llave AES-256 invalida")?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, datos)
        .map_err(|e| anyhow::anyhow!("Error al cifrar evidencia: {e}"))?;
    let mut salida = Vec::with_capacity(12 + ciphertext.len());
    salida.extend_from_slice(&nonce_bytes);
    salida.extend_from_slice(&ciphertext);
    Ok(salida)
}

/// Descifra bytes de evidencia previamente cifrados con `cifrar_evidencia`.
pub fn descifrar_evidencia(blob: &[u8], llave_hex: &str) -> Result<Vec<u8>> {
    if blob.len() < 13 {
        bail!("Blob de evidencia corrupto o demasiado corto");
    }
    let llave = decodificar_llave(llave_hex)?;
    let cipher = Aes256Gcm::new_from_slice(&llave).context("Llave AES-256 invalida")?;
    let nonce = Nonce::from_slice(&blob[..12]);
    let plaintext = cipher
        .decrypt(nonce, &blob[12..])
        .map_err(|e| anyhow::anyhow!("Error al descifrar evidencia: {e}"))?;
    Ok(plaintext)
}

fn decodificar_llave(llave_hex: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(llave_hex.trim()).context("La llave debe estar en hexadecimal")?;
    if bytes.len() != 32 {
        bail!("Se requiere una llave AES-256 de 32 bytes (64 caracteres hex)");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cifrado_y_descifrado_evidencia() {
        let llave = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let original = b"Captura de evidencia sanitizada";
        let cifrado = cifrar_evidencia(original, llave).unwrap();
        assert_ne!(cifrado.as_slice(), original);
        let descifrado = descifrar_evidencia(&cifrado, llave).unwrap();
        assert_eq!(descifrado.as_slice(), original);
    }
}
