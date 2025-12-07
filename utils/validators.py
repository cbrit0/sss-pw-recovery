from typing import List, Dict

class ContactValidator:
    @staticmethod
    def validate_contacts(contacts: List[Dict]) -> tuple:
        if not contacts or len(contacts) < 2:
            return False, "At least 2 contacts are needed"
        if len(contacts) > 10:
            return False, "Maximum 10 contacts"
        
        emails = set()
        for contact in contacts:
            if not contact.get('name') or not contact.get('email'):
                return False, "Contacts must have name and email"
            if contact['email'] in emails:
                return False, f"Email already exists: {contact['email']}"
            emails.add(contact['email'])
        
        return True, None
    
    @staticmethod
    def validate_threshold(threshold: int, total_contacts: int) -> tuple:
        if threshold < 2:
            return False, "Threshold must be greater than 2"
        if threshold > total_contacts:
            return False, "Threshold cannot be greater than total contacts"
        return True, None
    
    @staticmethod
    def validate_secret(secret: str, min_length: int = 8) -> tuple:
        if not secret:
            return False, "Password cannot be empty"
        if len(secret) < min_length:
            return False, f"Minimum {min_length} characters"
        return True, None

class PackageValidator:
    @staticmethod
    def validate_package_structure(package: Dict) -> tuple:
        required = ['contact_info', 'encrypted_share', 'keys']
        for field in required:
            if field not in package:
                return False, f"{field} is missing"
        
        if 'email' not in package['contact_info']:
            return False, "email is missing"
        if 'data' not in package['encrypted_share']:
            return False, "data is missing"
        
        required_keys = ['ecdh_private_key', 'signing_private_key']
        for key in required_keys:
            if key not in package['keys']:
                return False, f"key: {key} is missing"
        
        return True, None
    