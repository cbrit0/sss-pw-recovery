from typing import List, Dict
from crypto.shamir import ShamirSecretSharing
from crypto.encryption import ECDHEncryption
from crypto.signatures import Ed25519Signature
from models.storage import ServerStorage
from utils.validators import ContactValidator, PackageValidator
from utils.package_builder import PackageBuilder
import secrets

class RecoverySystem:
    def __init__(self):
        self.shamir = ShamirSecretSharing()
        self.ecdh = ECDHEncryption()
        self.ed25519 = Ed25519Signature()
        self.storage = ServerStorage()
        
        self.contacts = []
        self.threshold = 0
        self._temp_contact_keys = {}
        self.session_id = None
        
    def setup(self, contacts: List[Dict], threshold: int):
        is_valid, error = ContactValidator.validate_contacts(contacts)
        if not is_valid:
            raise ValueError(error)
        
        is_valid, error = ContactValidator.validate_threshold(threshold, len(contacts))
        if not is_valid:
            raise ValueError(error)
        
        self.contacts = contacts
        self.threshold = threshold
        
        for contact in contacts:
            ecdh_private, ecdh_public = self.ecdh.generate_key_pair()
            signing_private, signing_public = self.ed25519.generate_signing_key_pair()
            
            self._temp_contact_keys[contact['email']] = {
                'ecdh_private_key': ecdh_private,
                'ecdh_public_key': ecdh_public,
                'signing_private_key': signing_private,
                'signing_public_key': signing_public,
                'name': contact['name']
            }
        
        self.storage.store_system_params(threshold, len(contacts))
    
    def create_shares(self, master_secret: str) -> List[Dict]:
        is_valid, error = ContactValidator.validate_secret(master_secret)
        if not is_valid:
            raise ValueError(error)
        
        print("[Creating Shares]")
        
        shares, commitments = self.shamir.split_secret_with_vss(
            master_secret, self.threshold, len(self.contacts)
        )
        
        self.storage.store_vss_commitments(commitments)
        
        vss_info = self.shamir.get_commitments_info()
        print(f"{vss_info['total_commitments']} VSS commitments")
        
        contact_packages = []
        
        for idx, (share, contact) in enumerate(zip(shares, self.contacts)):
            email = contact['email']
            keys = self._temp_contact_keys[email]
            
            encrypted = self.ecdh.encrypt(share, keys['ecdh_public_key'])
            
            self.storage.store_contact_metadata(
                idx, contact['name'], email,
                keys['signing_public_key'].decode('utf-8')
            )
            
            package = PackageBuilder.build_contact_package(
                idx, contact['name'], email,
                encrypted.hex(), share[:30] + '...',
                {'private': keys['ecdh_private_key'],
                 'public': keys['ecdh_public_key']},
                {'private': keys['signing_private_key'],
                 'public': keys['signing_public_key']}
            )

            contact_packages.append(package)
        
        return contact_packages
    
    def get_server_storage_info(self) -> Dict:
        return self.storage.get_storage_info()
    
    def start_recovery_session(self) -> str:
        self.session_id = secrets.token_hex(32)
        return self.session_id
    
    def recover_from_uploaded_packages(self, contact_packages: List[Dict]) -> str:
        threshold = self.storage.data['system_params']['threshold']
        
        if len(contact_packages) < threshold:
            raise ValueError(f"{threshold} packages are needed")
        
        session_id = self.start_recovery_session()
        print(f"[Recovery]")
        print(f"Session ID: {session_id}")
        
        verified_shares = []
        
        for idx, package in enumerate(contact_packages):
            is_valid, error = PackageValidator.validate_package_structure(package)
            if not is_valid:
                raise Exception(f"Package #{idx+1} invalid: {error}")
            
            contact_name = package['contact_info']['name']
            contact_email = package['contact_info']['email']
            share_index = package['contact_info']['share_index']
            
            print(f"[Package #{idx+1}] {contact_name}")
            
            try:
                encrypted_hex = package['encrypted_share']['data']
                ecdh_private = package['keys']['ecdh_private_key'].encode('utf-8')
                encrypted_bytes = bytes.fromhex(encrypted_hex)
                decrypted_share = self.ecdh.decrypt(encrypted_bytes, ecdh_private)
                print("Decrypted")
            except Exception as e:
                raise Exception(f"Decryption error: {e}")
            
            try:
                signing_private = package['keys']['signing_private_key'].encode('utf-8')
                signature = self.ed25519.sign_share(
                    decrypted_share, signing_private, session_id, contact_email
                )
                print("Signed")
            except Exception as e:
                raise Exception(f"Signing error: {e}")
            
            try:
                server_metadata = self.storage.get_contact_metadata(share_index)
                signing_public = server_metadata['signing_public_key'].encode('utf-8')
                self.ed25519.verify_share_signature(
                    decrypted_share, signature, signing_public,
                    session_id, contact_email, 300
                )
                print(f"Signature verified")
            except Exception as e:
                raise Exception(f"Signature verification error: {e}")
            
            try:
                vss_commitments = self.storage.get_vss_commitments()
                is_valid = self.shamir.verify_share_vss(
                    decrypted_share, vss_commitments
                )
                if not is_valid:
                    raise Exception("Invalid share")
                print(f"VSS verified")
            except Exception as e:
                raise Exception(f"VSS error: {e}")
            
            verified_shares.append(decrypted_share)
        
        print(f"[Cross Validation]")
        vss_commitments = self.storage.get_vss_commitments()
        valid_shares, invalid = self.shamir.verify_all_shares_vss(
            verified_shares, vss_commitments
        )
        
        if invalid:
            raise Exception(f"Shares failed verification")
        
        print(f"Verification successful")
        print("[Reconstruction]")
        recovered = self.shamir.recover_secret(verified_shares)
        print(f"Secret recovered")
        
        return recovered
    
    def get_contact_metadata(self) -> List[Dict]:
        return self.storage.data['contact_metadata']

    def clear_temporary_data(self):
        self._temp_contact_keys.clear()
    
    def export_to_dict(self) -> Dict:
        return {
            'server_storage': self.storage.export()
        }
    