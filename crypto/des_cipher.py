import binascii

class DES:
    """
    A manual implementation of the Data Encryption Standard (DES).
    This class handles key generation, padding, and the 16-round Feistel network.
    """
    def __init__(self):
        self.round_keys = []
        self.is_user_defined_schedule = False

        # --- Base Permutations & Rotations ---
        self.PC_1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
        self.ROTATIONS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
        self.PC_2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
        self.IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
        self.FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]

        # --- Expansion (g) and Permutation (p) Arrays ---
        self.g = [
            32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1
        ]
        
        self.p = [
            16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
            2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25
        ]

        # --- The 8 S-Boxes ---
        self.s1 = [
            [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
            [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
            [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
            [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
        ]
        self.s2 = [
            [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
            [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
            [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
            [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
        ]
        self.s3 = [
            [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
            [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
            [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
            [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
        ]
        self.s4 = [
            [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
            [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
            [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
            [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
        ]
        self.s5 = [
            [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
            [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
            [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
            [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
        ]
        self.s6 = [
            [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
            [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
            [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
            [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
        ]
        self.s7 = [
            [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
            [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
            [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
            [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
        ]
        self.s8 = [
            [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
            [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
            [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
            [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
        ]
        
        # Group S-boxes for easy indexing
        self.s = [self.s1, self.s2, self.s3, self.s4, self.s5, self.s6, self.s7, self.s8]

    def utf_to_bin(self, text):
        """Converts standard text into a stream of binary bits."""
        return ''.join(format(ord(c), '08b') for c in text)

    def bin_to_utf(self, binary_str):
        """
        Converts binary back into text.
        Crucially strips null bytes ('\x00') to remove padding added during encryption.
        """
        chars = [chr(int(binary_str[i:i+8], 2)) for i in range(0, len(binary_str), 8)]
        raw_text = ''.join(chars)
        clean_text = raw_text.strip('\x00')
        return clean_text

    def bin_to_hex(self, binary_str):
        """Converts binary to Hexadecimal to display neat ciphertexts."""
        val = int(binary_str, 2)
        hex_str = hex(val)[2:]
        return hex_str.zfill(len(binary_str) // 4)

    def hex_to_bin(self, hex_str):
        """Converts user-provided Hexadecimal ciphertext back into binary bits."""
        val = int(hex_str, 16)
        bin_str = bin(val)[2:]
        return bin_str.zfill(len(hex_str) * 4)

    def permute(self, data, table):
        """Reorders bits in the data string based on a given permutation table."""
        return ''.join(data[i - 1] for i in table)

    def build_key_schedule(self, binary_key):
        """
        Generates the 16 round keys. Applies PC-1 to drop parity bits, 
        splits the key into halves, rotates them, and applies PC-2.
        """
        binary_key = binary_key.ljust(64, '0')[:64]
        permuted_key = self.permute(binary_key, self.PC_1)
        left, right = permuted_key[:28], permuted_key[28:]
        
        self.round_keys = []
        for shift in self.ROTATIONS:
            left = left[shift:] + left[:shift]
            right = right[shift:] + right[:shift]
            self.round_keys.append(self.permute(left + right, self.PC_2))

    def feistel_logic(self, right_half, round_key):
        """
        The core Feistel function. Expands the 32-bit right half, XORs it with
        the 48-bit round key, passes it through the S-Boxes, and applies P-permutation.
        """
        # 1. Expand the 32-bit right half to 48 bits using the Expansion Table (g)
        expanded = self.permute(right_half, self.g)
        
        # 2. XOR the expanded right half with the 48-bit round key
        xored_val = int(expanded, 2) ^ int(round_key, 2)
        xored_str = f"{xored_val:048b}" # Ensure it stays 48 bits long
        
        # 3. S-Box Substitution (Shrink 48 bits back to 32 bits)
        s_out = ""
        for i in range(8):
            # Grab 6-bit chunks
            chunk = xored_str[i*6:(i+1)*6]
            
            # Row is the 1st and 6th bit, Column is the 2nd, 3rd, 4th, 5th bits
            row = int(chunk[0] + chunk[5], 2)
            col = int(chunk[1:5], 2)
            
            # Lookup the value in the corresponding S-box
            val = self.s[i][row][col]
            s_out += f"{val:04b}" # Append as a 4-bit binary string
            
        # 4. Final P-Box Permutation
        return self.permute(s_out, self.p)

    def encrypt(self, secret_key, binary_data):
        """
        Encrypts data by applying padding, splitting into 64-bit blocks, 
        running Initial Permutation (IP), 16 Feistel rounds, and Final Permutation (FP).
        """
        if not self.is_user_defined_schedule:
            self.build_key_schedule(self.utf_to_bin(secret_key))
        
        # PADDING LOGIC: Ensure data is a perfect multiple of 64 bits
        padding = (64 - len(binary_data) % 64) % 64
        if padding != 0:
            binary_data = ('0' * padding) + binary_data

        blocks = [binary_data[i:i+64] for i in range(0, len(binary_data), 64)]
        encrypted_blocks = []
        
        # 16-Round Feistel Network Loop
        for block in blocks:
            block = self.permute(block, self.IP)
            left, right = block[:32], block[32:]
            
            for i in range(16):
                f_out = self.feistel_logic(right, self.round_keys[i])
                # XOR left half with Feistel output
                new_right = f"{int(left, 2) ^ int(f_out, 2):032b}"
                left, right = right, new_right
                
            # Swap halves at the end and apply Final Permutation
            combined = right + left
            encrypted_blocks.append(self.permute(combined, self.FP))
            
        return "".join(encrypted_blocks) 

    def decrypt(self, secret_key, binary_data):
        """
        Decrypts data. Follows the exact same logic as encryption, 
        but applies the 16 round keys in reverse order.
        """
        if not self.is_user_defined_schedule:
            self.build_key_schedule(self.utf_to_bin(secret_key))
            
        # Reversing the keys is what allows decryption to work
        self.round_keys.reverse()
        
        blocks = [binary_data[i:i+64] for i in range(0, len(binary_data), 64)]
        decrypted_blocks = []
        
        # 16-Round Feistel Network Loop (using reversed keys)
        for block in blocks:
            block = self.permute(block, self.IP)
            left, right = block[:32], block[32:]
            
            for i in range(16):
                f_out = self.feistel_logic(right, self.round_keys[i])
                new_right = f"{int(left, 2) ^ int(f_out, 2):032b}"
                left, right = right, new_right
                
            combined = right + left
            decrypted_blocks.append(self.permute(combined, self.FP))
            
        return "".join(decrypted_blocks)