# DES (Data Encryption Standard) Implementation in Python

A clean and educational **Python** implementation of the **Data Encryption Standard (DES)** symmetric-key block cipher algorithm.

##  Overview
This project demonstrates how the DES algorithm encrypts and decrypts 64-bit blocks of data using a 56-bit effective key (64-bit input key with 8 parity bits) across 16 Feistel rounds.

##  Key Features
- **Key Generation (Key Schedule):** PC-1 permutation, left circular shifts, and PC-2 compression to generate 16 round subkeys (48-bit each).
- **Initial & Final Permutations (IP / IP⁻¹):** Bit-level permutation of the 64-bit data block.
- **Feistel Function (F-Function):** Expansion (E-box), XOR with round subkey, S-box substitution (8 S-boxes), and P-box permutation.
- **Encryption & Decryption:** Full bidirectional support using reversed subkeys for decryption.

##  Technologies Used
- **Language:** Python 3.x
- **Concepts:** Symmetric Cryptography, Feistel Network, Bitwise & Permutation Operations

##  How to Run
```bash
git clone [https://github.com/moamenosama82-design/SDES.git](https://github.com/moamenosama82-design/SDES.git)
cd SDES
python main.py
