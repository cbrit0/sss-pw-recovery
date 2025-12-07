from datetime import datetime
from typing import Dict

class PackageBuilder:
    @staticmethod
    def build_contact_package(index: int, contact_name: str, contact_email: str,
                              encrypted_share: str, share_preview: str,
                              ecdh_keys: Dict, signing_keys: Dict) -> Dict:
        return {
            'version': '1.0',
            'generated_at': datetime.now().isoformat(),
            'contact_info': {
                'name': contact_name,
                'email': contact_email,
                'share_index': index
            },
            'encrypted_share': {
                'data': encrypted_share,
                'preview': share_preview
            },
            'keys': {
                'ecdh_private_key': ecdh_keys['private'].decode('utf-8'),
                'ecdh_public_key': ecdh_keys['public'].decode('utf-8'),
                'signing_private_key': signing_keys['private'].decode('utf-8'),
                'signing_public_key': signing_keys['public'].decode('utf-8')
            }
        }
