# Sistema Web de Criptografía Integral con Firma Digital

Proyecto final de Criptografía, Universidad Tecnológica de Panamá, Centro Regional de Veraguas, grupo 4S3222.
Facilitadora: Vanessa Núñez M.
Autores: Fabian Moreno, Luis Gonzaléz

## Módulos

- Cifrado simétrico: AES, DES, 3DES y TEA 
- Cifrado asimétrico: RSA, ElGamal y ECC
- Funciones hash: SHA-256 y SHA-512
- Firma digital: RSA-PSS y ECDSA

## Cómo ejecutarlo

Requiere Python 3. Desde una terminal:

    cd proyecto_cripto
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    python app.py

Luego abrir http://127.0.0.1:5000 en el navegador.

## Estructura

- proyecto_cripto/app.py: servidor Flask con la lógica criptográfica
- proyecto_cripto/templates/index.html: interfaz web
- proyecto_cripto/requirements.txt: dependencias
