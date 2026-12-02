"""
Sistema Web de Criptografía Integral con Firma Digital
Universidad Tecnológica de Panamá - Criptografía
Módulos: cifrado simétrico, asimétrico, hash y firma digital.
"""
import base64
import hashlib
import json
import os
import struct

from flask import Flask, jsonify, render_template, request

# pycryptodome: cifrados simétricos y utilidades de números grandes
from Crypto.Cipher import AES, DES, DES3
from Crypto.Util import number
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Util.Padding import pad, unpad

# cryptography: RSA, ECC y firmas
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
def b64e(datos: bytes) -> str:
    return base64.b64encode(datos).decode()


def derivar_clave(clave: str, longitud: int) -> bytes:
    """Convierte la contraseña del usuario en una clave del tamaño requerido
    usando SHA-256 (simplificación didáctica; en producción se usa PBKDF2/Argon2)."""
    return hashlib.sha256(clave.encode()).digest()[:longitud]


def error(msg, codigo=400):
    return jsonify(error=msg), codigo


# ---------------------------------------------------------------------------
# 1. CIFRADO SIMÉTRICO: AES, DES, 3DES (pycryptodome) y TEA (manual)
# ---------------------------------------------------------------------------
def tea_cifrar_bloque(bloque: bytes, k: tuple) -> bytes:
    """TEA: bloque de 64 bits, clave de 128 bits, 32 ciclos (Wheeler y Needham, 1994)."""
    v0, v1 = struct.unpack(">2I", bloque)
    delta, mask, suma = 0x9E3779B9, 0xFFFFFFFF, 0
    for _ in range(32):
        suma = (suma + delta) & mask
        v0 = (v0 + (((v1 << 4) + k[0]) ^ (v1 + suma) ^ ((v1 >> 5) + k[1]))) & mask
        v1 = (v1 + (((v0 << 4) + k[2]) ^ (v0 + suma) ^ ((v0 >> 5) + k[3]))) & mask
    return struct.pack(">2I", v0, v1)


def tea_descifrar_bloque(bloque: bytes, k: tuple) -> bytes:
    v0, v1 = struct.unpack(">2I", bloque)
    delta, mask = 0x9E3779B9, 0xFFFFFFFF
    suma = (delta * 32) & mask
    for _ in range(32):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + suma) ^ ((v0 >> 5) + k[3]))) & mask
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + suma) ^ ((v1 >> 5) + k[1]))) & mask
        suma = (suma - delta) & mask
    return struct.pack(">2I", v0, v1)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def tea_cbc_cifrar(datos: bytes, clave16: bytes) -> bytes:
    k = struct.unpack(">4I", clave16)
    iv = os.urandom(8)
    datos = pad(datos, 8)
    previo, salida = iv, b""
    for i in range(0, len(datos), 8):
        previo = tea_cifrar_bloque(xor_bytes(datos[i:i + 8], previo), k)
        salida += previo
    return iv + salida


def tea_cbc_descifrar(raw: bytes, clave16: bytes) -> bytes:
    k = struct.unpack(">4I", clave16)
    iv, cuerpo = raw[:8], raw[8:]
    previo, salida = iv, b""
    for i in range(0, len(cuerpo), 8):
        bloque = cuerpo[i:i + 8]
        salida += xor_bytes(tea_descifrar_bloque(bloque, k), previo)
        previo = bloque
    return unpad(salida, 8)


def simetrico(alg: str, op: str, texto: str, clave: str) -> str:
    if alg == "TEA":
        k = derivar_clave(clave, 16)
        if op == "cifrar":
            return b64e(tea_cbc_cifrar(texto.encode(), k))
        return tea_cbc_descifrar(base64.b64decode(texto), k).decode()

    # AES (clave 256 bits, bloque 16), DES (clave 64 bits, bloque 8), 3DES (clave 192 bits, bloque 8)
    modulo, tam_clave, tam_bloque = {
        "AES": (AES, 32, 16),
        "DES": (DES, 8, 8),
        "3DES": (DES3, 24, 8),
    }[alg]
    k = derivar_clave(clave, tam_clave)
    if alg == "3DES":
        k = DES3.adjust_key_parity(k)

    if op == "cifrar":
        iv = os.urandom(tam_bloque)  # vector de inicialización aleatorio (modo CBC)
        ct = modulo.new(k, modulo.MODE_CBC, iv).encrypt(pad(texto.encode(), tam_bloque))
        return b64e(iv + ct)

    raw = base64.b64decode(texto)
    iv, ct = raw[:tam_bloque], raw[tam_bloque:]
    return unpad(modulo.new(k, modulo.MODE_CBC, iv).decrypt(ct), tam_bloque).decode()


@app.route("/api/simetrico", methods=["POST"])
def api_simetrico():
    d = request.json
    try:
        if not d.get("clave"):
            return error("Ingresa una clave.")
        return jsonify(resultado=simetrico(d["algoritmo"], d["operacion"], d["texto"], d["clave"]))
    except Exception:
        return error("No se pudo procesar: revisa la clave, el algoritmo y el texto (debe estar en Base64 al descifrar).")


# ---------------------------------------------------------------------------
# 2. CIFRADO ASIMÉTRICO: RSA, ElGamal (manual) y ECC (ECIES)
# ---------------------------------------------------------------------------
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def pem_privada(k) -> str:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


def pem_publica(k) -> str:
    return k.public_key().public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def primo_seguro(bits=256) -> int:
    """Genera un primo seguro p = 2q + 1 (q primo). Tamaño reducido para fines didácticos."""
    while True:
        q = number.getPrime(bits - 1)
        p = 2 * q + 1
        if number.isPrime(p):
            return p


@app.route("/api/claves", methods=["POST"])
def api_claves():
    tipo = request.json["tipo"]
    if tipo == "rsa":
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return jsonify(publica=pem_publica(k), privada=pem_privada(k))
    if tipo == "ecc":
        k = ec.generate_private_key(ec.SECP256R1())
        return jsonify(publica=pem_publica(k), privada=pem_privada(k))
    if tipo == "elgamal":
        p, g = primo_seguro(256), 2
        x = number.getRandomRange(2, p - 2)   # clave privada
        y = pow(g, x, p)                      # clave pública: y = g^x mod p
        pub = {"p": str(p), "g": str(g), "y": str(y)}
        priv = {"p": str(p), "g": str(g), "x": str(x)}
        return jsonify(publica=json.dumps(pub), privada=json.dumps(priv))
    return error("Tipo de clave no válido.")


# --- RSA ---
def rsa_cifrar(texto, pub_pem):
    pub = serialization.load_pem_public_key(pub_pem.encode())
    return b64e(pub.encrypt(texto.encode(), OAEP))  # máx. ~190 bytes con clave de 2048 bits


def rsa_descifrar(texto, priv_pem):
    priv = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    return priv.decrypt(base64.b64decode(texto), OAEP).decode()


# --- ElGamal: c1 = g^k mod p ; c2 = m * y^k mod p ; m = c2 * (c1^x)^-1 mod p ---
def elgamal_cifrar(texto, pub_json):
    pub = json.loads(pub_json)
    p, g, y = int(pub["p"]), int(pub["g"]), int(pub["y"])
    tam = (p.bit_length() - 1) // 8          # bytes por bloque (el mensaje debe ser < p)
    datos, partes = texto.encode(), []
    for i in range(0, len(datos), tam):
        m = bytes_to_long(datos[i:i + tam])
        k = number.getRandomRange(2, p - 2)  # valor efímero distinto por bloque
        c1 = pow(g, k, p)
        c2 = (m * pow(y, k, p)) % p
        partes.append(f"{c1:x}:{c2:x}")
    return ";".join(partes)


def elgamal_descifrar(texto, priv_json):
    priv = json.loads(priv_json)
    p, x = int(priv["p"]), int(priv["x"])
    salida = b""
    for parte in texto.split(";"):
        c1, c2 = (int(v, 16) for v in parte.split(":"))
        s = pow(c1, x, p)                    # secreto compartido
        m = (c2 * pow(s, -1, p)) % p         # inverso modular de s
        salida += long_to_bytes(m)
    return salida.decode()


# --- ECC: ECIES = ECDH (P-256) + HKDF-SHA256 + AES-GCM ---
def ecc_cifrar(texto, pub_pem):
    pub = serialization.load_pem_public_key(pub_pem.encode())
    efimera = ec.generate_private_key(ec.SECP256R1())
    secreto = efimera.exchange(ec.ECDH(), pub)
    clave = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"utp-ecies").derive(secreto)
    nonce = os.urandom(12)
    ct = AESGCM(clave).encrypt(nonce, texto.encode(), None)
    punto = efimera.public_key().public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint)
    return b64e(punto + nonce + ct)          # 65 bytes + 12 bytes + cifrado


def ecc_descifrar(texto, priv_pem):
    priv = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    raw = base64.b64decode(texto)
    punto, nonce, ct = raw[:65], raw[65:77], raw[77:]
    pub_efimera = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), punto)
    secreto = priv.exchange(ec.ECDH(), pub_efimera)
    clave = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"utp-ecies").derive(secreto)
    return AESGCM(clave).decrypt(nonce, ct, None).decode()


@app.route("/api/asimetrico", methods=["POST"])
def api_asimetrico():
    d = request.json
    funciones = {
        ("RSA", "cifrar"): rsa_cifrar, ("RSA", "descifrar"): rsa_descifrar,
        ("ElGamal", "cifrar"): elgamal_cifrar, ("ElGamal", "descifrar"): elgamal_descifrar,
        ("ECC", "cifrar"): ecc_cifrar, ("ECC", "descifrar"): ecc_descifrar,
    }
    try:
        if not d.get("clave"):
            return error("Genera o pega la clave correspondiente.")
        return jsonify(resultado=funciones[(d["algoritmo"], d["operacion"])](d["texto"], d["clave"]))
    except Exception:
        return error("No se pudo procesar: revisa que la clave sea la correcta (pública para cifrar, "
                     "privada para descifrar) y que el texto sea válido.")


# ---------------------------------------------------------------------------
# 3. FUNCIONES HASH: SHA-256 y SHA-512
# ---------------------------------------------------------------------------
@app.route("/api/hash", methods=["POST"])
def api_hash():
    d = request.json
    alg = d["algoritmo"]
    if alg not in ("sha256", "sha512"):
        return error("Algoritmo no válido.")
    return jsonify(resultado=hashlib.new(alg, d["texto"].encode()).hexdigest())


# ---------------------------------------------------------------------------
# 4. FIRMA DIGITAL: hash del mensaje + firma con clave privada (RSA-PSS o ECDSA)
# ---------------------------------------------------------------------------
def obtener_hash(nombre):
    return hashes.SHA256() if nombre == "sha256" else hashes.SHA512()


@app.route("/api/firmar", methods=["POST"])
def api_firmar():
    d = request.json
    try:
        h = obtener_hash(d["hash"])
        digest = hashlib.new(d["hash"], d["texto"].encode()).digest()   # 1) resumen del mensaje
        priv = serialization.load_pem_private_key(d["clave"].encode(), password=None)
        if isinstance(priv, rsa.RSAPrivateKey):                         # 2) firma del resumen
            firma = priv.sign(digest,
                              padding.PSS(mgf=padding.MGF1(h), salt_length=padding.PSS.MAX_LENGTH),
                              utils.Prehashed(h))
        else:
            firma = priv.sign(digest, ec.ECDSA(utils.Prehashed(h)))
        return jsonify(hash=digest.hex(), firma=b64e(firma))
    except Exception:
        return error("No se pudo firmar: usa una clave PRIVADA válida (RSA o ECC).")


@app.route("/api/verificar", methods=["POST"])
def api_verificar():
    d = request.json
    try:
        h = obtener_hash(d["hash"])
        digest = hashlib.new(d["hash"], d["texto"].encode()).digest()   # se recalcula el hash
        pub = serialization.load_pem_public_key(d["clave"].encode())
        firma = base64.b64decode(d["firma"])
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(firma, digest,
                       padding.PSS(mgf=padding.MGF1(h), salt_length=padding.PSS.MAX_LENGTH),
                       utils.Prehashed(h))
        else:
            pub.verify(firma, digest, ec.ECDSA(utils.Prehashed(h)))
        return jsonify(valida=True, mensaje="Firma VÁLIDA: el mensaje es auténtico y no fue modificado.")
    except Exception:
        return jsonify(valida=False,
                       mensaje="Firma INVÁLIDA: el mensaje fue alterado o la clave/firma no corresponde.")


@app.route("/")
def index():
    return render_template("index.html")


if __name__ == "__main__":
     app.run(debug=True)

    
