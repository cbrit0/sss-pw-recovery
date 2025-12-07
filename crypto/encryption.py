from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from typing import Tuple
import os

class ECDHEncryption:
    @staticmethod
    def generate_key_pair() -> Tuple[bytes, bytes]:
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        public_key = private_key.public_key()
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return private_pem, public_pem
    
    @staticmethod
    def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b'share-encryption',
            backend=default_backend()
        )
        return hkdf.derive(shared_secret)
    
    @staticmethod
    def encrypt(data: str, recipient_public_key_pem: bytes) -> bytes:
        recipient_public_key = serialization.load_pem_public_key(
            recipient_public_key_pem, backend=default_backend()
        )
        
        ephemeral_private_key = ec.generate_private_key(
            ec.SECP256R1(), default_backend()
        )
        ephemeral_public_key = ephemeral_private_key.public_key()
        
        shared_secret = ephemeral_private_key.exchange(ec.ECDH(), recipient_public_key)
        salt = os.urandom(16)
        aes_key = ECDHEncryption._derive_key(shared_secret, salt)
        nonce = os.urandom(12)
        
        aesgcm = AESGCM(aes_key)
        ciphertext = aesgcm.encrypt(nonce, data.encode('utf-8'), None)
        
        ephemeral_public_pem = ephemeral_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        ephemeral_length = len(ephemeral_public_pem).to_bytes(4, 'big')
        encrypted_data = ephemeral_length + ephemeral_public_pem + salt + nonce + ciphertext
        
        return encrypted_data
    
    @staticmethod
    def decrypt(encrypted_data: bytes, recipient_private_key_pem: bytes) -> str:
        ephemeral_length = int.from_bytes(encrypted_data[:4], 'big')
        offset = 4
        
        ephemeral_public_pem = encrypted_data[offset:offset + ephemeral_length]
        offset += ephemeral_length
        
        salt = encrypted_data[offset:offset + 16]
        offset += 16
        
        nonce = encrypted_data[offset:offset + 12]
        offset += 12
        
        ciphertext = encrypted_data[offset:]
        
        recipient_private_key = serialization.load_pem_private_key(
            recipient_private_key_pem, password=None, backend=default_backend()
        )
        
        ephemeral_public_key = serialization.load_pem_public_key(
            ephemeral_public_pem, backend=default_backend()
        )
        
        shared_secret = recipient_private_key.exchange(ec.ECDH(), ephemeral_public_key)
        aes_key = ECDHEncryption._derive_key(shared_secret, salt)
        
        aesgcm = AESGCM(aes_key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode('utf-8')
        except Exception as e:
            raise Exception(f"Authentication error: {str(e)}")
        