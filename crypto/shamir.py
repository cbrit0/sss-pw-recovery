from typing import List, Tuple
from ecdsa import NIST256p
from ecdsa.ellipticcurve import Point
from ecdsa.util import randrange

class ShamirSecretSharing:
    CURVE = NIST256p
    ORDER = CURVE.order
    GENERATOR = CURVE.generator
    
    def __init__(self):
        self.commitments: List[Point] = []
    
    def _string_to_int(self, secret: str) -> int:
        secret_bytes = secret.encode('utf-8')
        num = int.from_bytes(secret_bytes, 'big')
        
        if num >= self.ORDER:
            raise ValueError(f"Secret must be <= 32 bytes/characters ASCII")
        return num

    def _int_to_string(self, number: int) -> str:
        try:
            num_bytes = (number.bit_length() + 7) // 8
            return number.to_bytes(num_bytes, 'big').decode('utf-8')
        except UnicodeDecodeError:
            return f"Hex: {hex(number)}"

    def split_secret_with_vss(self, secret: str, threshold: int, 
                              total_shares: int) -> Tuple[List[str], List[str]]:
        if threshold < 2 or threshold > total_shares:
            raise ValueError("Invalid threshold")

        secret_int = self._string_to_int(secret)
        
        coeffs = [secret_int] + [randrange(self.ORDER) for _ in range(threshold - 1)]
        
        self.commitments = [self.GENERATOR * a_i for a_i in coeffs]
        
        serialized_commitments = [c.to_bytes(encoding='compressed').hex() for c in self.commitments]
        
        shares = []
        for x in range(1, total_shares + 1):
            y = 0
            for coeff in reversed(coeffs):
                y = (y * x + coeff) % self.ORDER
            
            share_str = f"{x}-{hex(y)[2:]}"
            shares.append(share_str)
            
        return shares, serialized_commitments

    def verify_share_vss(self, share: str, serialized_commitments: List[str]) -> bool:
        try:
            idx_str, val_hex = share.split('-')
            x = int(idx_str)
            y = int(val_hex, 16)
            
            commitments = [Point.from_bytes(self.CURVE.curve, bytes.fromhex(c)) 
                          for c in serialized_commitments]
            
            lhs = self.GENERATOR * y

            rhs = None
            for j, commitment in enumerate(commitments):
                scalar_factor = pow(x, j, self.ORDER)
                term = commitment * scalar_factor
                
                if rhs is None:
                    rhs = term
                else:
                    rhs = rhs + term
            
            return lhs == rhs
            
        except Exception as e:
            print(f"Verification error: {e}")
            return False

    def verify_all_shares_vss(self, shares: List[str], 
                              serialized_commitments: List[str]) -> Tuple[List[str], List[int]]:
        valid_shares = []
        invalid_indices = []
        
        for idx, share in enumerate(shares):
            share_idx = int(share.split('-')[0])
            
            if self.verify_share_vss(share, serialized_commitments):
                valid_shares.append(share)
                print(f"Share #{share_idx} verified (valid Feldman P-256)")
            else:
                invalid_indices.append(idx)
                print(f"Share #{share_idx} REJECTED (invalid Feldman P-256)")
        
        return valid_shares, invalid_indices

    def recover_secret(self, shares: List[str]) -> str:
        if len(shares) < 2:
            raise ValueError("At least 2 shares are needed")
            
        x_s = []
        y_s = []
        
        for share in shares:
            parts = share.split('-')
            x_s.append(int(parts[0]))
            y_s.append(int(parts[1], 16))
            
        # Lagrange Interpolation
        secret_int = 0
        for i in range(len(x_s)):
            numerator = 1
            denominator = 1
            
            for j in range(len(x_s)):
                if i == j:
                    continue
                
                numerator = (numerator * (0 - x_s[j])) % self.ORDER
                denominator = (denominator * (x_s[i] - x_s[j])) % self.ORDER
                
            lagrange_coeff = (numerator * pow(denominator, -1, self.ORDER)) % self.ORDER
            secret_int = (secret_int + y_s[i] * lagrange_coeff) % self.ORDER
            
        return self._int_to_string(secret_int)

    def get_commitments_info(self) -> dict:
        return {
            'total_commitments': len(self.commitments),
            'verification_method': 'Feldman VSS (NIST P-256)',
            'curve': 'secp256r1',
            'curve_order_bits': self.ORDER.bit_length()
        }
    