from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from typing import Tuple
import time

class Ed25519Signature:
    @staticmethod
    def generate_signing_key_pair() -> Tuple[bytes, bytes]:
        private_key = ed25519.Ed25519PrivateKey.generate()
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
    def sign_share(decrypted_share: str, signing_private_key_pem: bytes, 
                   session_id: str, contact_email: str) -> bytes:
        private_key = serialization.load_pem_private_key(
            signing_private_key_pem, password=None, backend=default_backend()
        )
        
        timestamp = str(int(time.time()))
        message = f"{decrypted_share}||{timestamp}||{session_id}||{contact_email}"
        signature = private_key.sign(message.encode('utf-8'))
        
        return signature
    
    @staticmethod
    def verify_share_signature(decrypted_share: str, signature: bytes, 
                               signing_public_key_pem: bytes, session_id: str,
                               contact_email: str, max_age_seconds: int = 300) -> bool:
        try:
            public_key = serialization.load_pem_public_key(
                signing_public_key_pem, backend=default_backend()
            )
            
            current_time = int(time.time())
            
            for time_offset in range(0, max_age_seconds + 1):
                try_timestamp = str(current_time - time_offset)
                message = f"{decrypted_share}||{try_timestamp}||{session_id}||{contact_email}"
                
                try:
                    public_key.verify(signature, message.encode('utf-8'))
                    signature_age = current_time - int(try_timestamp)
                    if signature_age > max_age_seconds:
                        raise Exception(f"Expired signature: {signature_age}s")
                    return True
                except:
                    continue
            
            raise Exception("Invalid signature or expired timestamp")
            
        except Exception as e:
            raise Exception(f"Signature verification error: {str(e)}")
        