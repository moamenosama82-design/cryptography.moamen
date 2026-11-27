from flask import Flask, render_template, request, jsonify
from des_cipher import DES
import os

# Initialize the Flask web application
app = Flask(__name__)

def save_key_to_file(key):
    """
    Saves the encryption/decryption key to a local text file for auditing.
    This fulfills the requirement to log keys securely on the backend.
    """
    try:
        # Open file in append mode ('a') so previous keys are not overwritten
        with open("saved_keys.txt", "a") as file:
            file.write(f"Key used: {key}\n")
    except Exception as e:
        print(f"Error saving key: {e}")

@app.route('/')
def home():
    """
    Serves the main frontend web interface to the user.
    """
    return render_template('index.html')

@app.route('/api/des/process', methods=['POST'])
def process_des():
    """
    The main API endpoint that handles asynchronous requests from the frontend.
    It extracts the JSON payload, validates the inputs, triggers the DES logic,
    and returns the processed ciphertext/plaintext.
    """
    # Extract data from the incoming JSON request
    data = request.json
    action = data.get('action')
    key = data.get('key')
    message = data.get('message')

    # Input Validation: Ensure the user provided both a key and a message
    if not key or not key.strip():
        return jsonify({"error": "Please provide a secret password (key)."}), 400
    if not message or not message.strip():
        return jsonify({"error": "Please provide a message to process."}), 400

    # Log the key to the local text file
    save_key_to_file(key)

    # Initialize the custom DES cipher class
    cipher = DES()
    
    try:
        if action == 'encrypt':
            # Convert the raw UTF-8 text into a binary string
            binary_message = cipher.utf_to_bin(message)
            # Perform the 16-round DES encryption
            binary_encrypted = cipher.encrypt(key, binary_message)
            # Convert the resulting binary into Hexadecimal for readable output
            result = cipher.bin_to_hex(binary_encrypted)
            
        elif action == 'decrypt':
            # Convert the inputted Hexadecimal ciphertext back into binary
            binary_input = cipher.hex_to_bin(message)
            # Perform the reverse 16-round DES decryption
            binary_decrypted = cipher.decrypt(key, binary_input)
            # Convert the decrypted binary back into UTF-8 text (stripping padding)
            result = cipher.bin_to_utf(binary_decrypted)
            
        else:
            return jsonify({"error": "Invalid action selected."}), 400

        # Return the final result to the frontend
        return jsonify({"result": result})

    except Exception as e:
        print(f"Server Error: {e}")
        return jsonify({"error": "An error occurred. Ensure your key and message formats are correct."}), 400

# Start the local development server on port 8080
if __name__ == '__main__':
    app.run(debug=True, port=8080)