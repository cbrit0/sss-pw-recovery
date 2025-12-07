from typing import Dict, List
import time

class ServerStorage:
    def __init__(self):
        self.data = {
            'contact_metadata': [],
            'vss_commitments': [],
            'system_params': {}
        }
    
    def store_system_params(self, threshold: int, total_shares: int):
        self.data['system_params'] = {
            'threshold': threshold,
            'total_shares': total_shares,
            'created_at': time.strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def store_contact_metadata(self, index: int, name: str, email: str, 
                               signing_public_key: str):
        self.data['contact_metadata'].append({
            'index': index,
            'name': name,
            'email': email,
            'signing_public_key': signing_public_key
        })
    
    def store_vss_commitments(self, commitments: List[str]):
        self.data['vss_commitments'] = commitments
    
    def get_contact_metadata(self, index: int) -> Dict:
        if index < len(self.data['contact_metadata']):
            return self.data['contact_metadata'][index]
        return None
    
    def get_vss_commitments(self) -> List[str]:
        return self.data['vss_commitments']
    
    def get_storage_info(self) -> Dict:
        return {
            'commitments_count': len(self.data['vss_commitments']),
            'contacts_count': len(self.data['contact_metadata']),
            'threshold': self.data['system_params'].get('threshold'),
        }
    
    def export(self) -> Dict:
        return self.data.copy()
    