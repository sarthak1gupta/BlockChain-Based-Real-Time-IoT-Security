from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
import sqlite3
import json
import hashlib
import paho.mqtt.client as mqtt
import threading
import time
from datetime import datetime
from web3 import Web3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import ecdsa
from ecdsa import VerifyingKey, SECP256k1
import binascii
import os
import logging
import sys

# Enhanced logging configuration
console_handler = logging.StreamHandler(sys.stdout)
console_handler.setLevel(logging.INFO)
console_handler.setFormatter(logging.Formatter(
    '%(asctime)s - %(levelname)s - [%(name)s] - %(message)s'
))
# Force UTF-8 encoding for console handler (Python 3.9+)
if hasattr(console_handler, 'setStream'):
    try:
        console_handler.setStream(open(sys.stdout.fileno(), mode='w', encoding='utf-8', buffering=1))
    except Exception:
        pass  # fallback to default if not possible

file_handler = logging.FileHandler('iot_app.log', encoding='utf-8')
file_handler.setLevel(logging.INFO)
file_handler.setFormatter(logging.Formatter(
    '%(asctime)s - %(levelname)s - [%(name)s] - %(message)s'
))

logging.basicConfig(
    level=logging.INFO,
    handlers=[console_handler, file_handler]
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = 'your_secret_key_here'  # Change this in production

# Load configuration
logger.info("🚀 Starting IoT Sensor Hub Application...")
logger.info("📋 Loading configuration files...")

with open('config.json', 'r') as f:
    config = json.load(f)
logger.info(f"✅ Configuration loaded: MQTT Broker={config['mqtt_broker']}:{config['mqtt_port']}")

with open('contract_abi.json', 'r') as f:
    contract_abi = json.load(f)
logger.info("✅ Smart contract ABI loaded")

# Web3 setup
logger.info(f"🔗 Connecting to blockchain: {config['rpc_url']}")
w3 = Web3(Web3.HTTPProvider(config['rpc_url']))
if w3.is_connected():
    logger.info("✅ Blockchain connection established")
    logger.info(f"📦 Latest block: {w3.eth.block_number}")
else:
    logger.error("❌ Failed to connect to blockchain")

contract = w3.eth.contract(
    address=Web3.to_checksum_address(config['contract_address']),
    abi=contract_abi
)
logger.info(f"📄 Smart contract initialized: {config['contract_address']}")

# Database setup
def init_database():
    conn = sqlite3.connect('iot_data.db')
    cursor = conn.cursor()
    
    # Create tables
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sensor_data (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            temperature REAL,
            humidity REAL,
            water_level REAL,
            distance REAL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            data_hash TEXT,
            blockchain_logged BOOLEAN DEFAULT FALSE
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS device_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS mqtt_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT,
            message_type TEXT,
            raw_message TEXT,
            processed BOOLEAN DEFAULT FALSE,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    conn.commit()
    conn.close()

# MQTT Client Setup
mqtt_client = mqtt.Client()

def on_connect(client, userdata, flags, rc):
    if rc == 0:
        logger.info("✅ Connected to MQTT broker successfully")
        client.subscribe("iot/sensor/data")
        client.subscribe("iot/device/heartbeat")
        logger.info("📡 Subscribed to topics: iot/sensor/data, iot/device/heartbeat")
    else:
        logger.error(f"❌ Failed to connect to MQTT broker with result code {rc}")

def on_message(client, userdata, msg):
    try:
        topic = msg.topic
        payload = msg.payload.decode('utf-8')
        
        logger.info(f"📨 Received MQTT message on topic: {topic}")
        logger.debug(f"📄 Raw payload: {payload[:100]}..." if len(payload) > 100 else f"📄 Raw payload: {payload}")
        
        # Log MQTT message
        log_mqtt_message(topic, payload)
        
        if topic == "iot/sensor/data":
            logger.info("🔄 Processing sensor data message")
            process_sensor_data(payload)
        elif topic == "iot/device/heartbeat":
            logger.info("💓 Processing heartbeat message")
            process_heartbeat(payload)
            
    except Exception as e:
        logger.error(f"❌ Error processing MQTT message: {e}")

def log_mqtt_message(topic, payload):
    """Log all MQTT messages to database"""
    try:
        data = json.loads(payload)
        device_id = data.get('device_id', 'unknown')
        logger.debug(f"📝 Logging MQTT message from device: {device_id}")
    except:
        device_id = 'unknown'
        logger.warning("⚠️ Could not parse device_id from MQTT message")
    
    conn = sqlite3.connect('iot_data.db')
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO mqtt_logs (device_id, message_type, raw_message)
        VALUES (?, ?, ?)
    ''', (device_id, topic, payload))
    
    conn.commit()
    conn.close()
    logger.debug(f"✅ MQTT message logged to database for device: {device_id}")

def process_sensor_data(payload):
    """Process encrypted and signed sensor data"""
    try:
        data = json.loads(payload)
        device_id = data['device_id']
        encrypted_data = bytes.fromhex(data['encrypted_data'])
        signature = data['signature']
        
        logger.info(f"🔍 Processing sensor data from device: {device_id}")
        
        # Get device info from blockchain using proper device ID hash
        try:
            device_id_bytes32 = device_id_to_bytes32(device_id)
            device_info = contract.functions.getDevice(device_id_bytes32).call()
            
            # Extract public key coordinates as bytes32
            pub_key_x_bytes = device_info[1]  # Already bytes32 from contract
            pub_key_y_bytes = device_info[2]  # Already bytes32 from contract
            is_active = device_info[5]
            
            logger.info(f"📋 Device status - Active: {is_active}")
            
            if not is_active:
                logger.warning(f"⚠️ Device {device_id} is not active in blockchain")
                return
                
        except Exception as e:
            logger.error(f"❌ Failed to get device info from blockchain: {e}")
            return
        
        # Verify ECDSA signature with proper format
        if config['security']['enable_signature_verification']:
            logger.debug("🔐 Verifying ECDSA signature...")
            if not verify_ecdsa_signature(encrypted_data, signature, pub_key_x_bytes, pub_key_y_bytes):
                logger.error(f"❌ Signature verification failed for device {device_id}")
                return
            logger.info("✅ Signature verification successful")
        
        # Continue with decryption and storage...
        # (rest of the function remains the same)
        
    except Exception as e:
        logger.error(f"❌ Error processing sensor data: {e}")

def verify_ecdsa_signature(data, signature, pub_key_x_bytes, pub_key_y_bytes):
    """Verify ECDSA signature with proper byte format handling"""
    try:
        # Convert bytes32 to integers for ECDSA library
        pub_key_x_int = int.from_bytes(pub_key_x_bytes, byteorder='big')
        pub_key_y_int = int.from_bytes(pub_key_y_bytes, byteorder='big')
        
        logger.debug(f"🔍 Public key coordinates: X={pub_key_x_int}, Y={pub_key_y_int}")
        
        # Create public key point
        public_key_point = ecdsa.ellipticcurve.Point(
            SECP256k1.generator.curve(),
            pub_key_x_int,
            pub_key_y_int
        )
        
        # Create verifying key
        verifying_key = VerifyingKey.from_public_point(public_key_point, curve=SECP256k1)
        
        # Convert signature from hex to bytes
        signature_bytes = bytes.fromhex(signature)
        
        # Hash the data
        data_hash = hashlib.sha256(data).digest()
        
        # Verify signature
        is_valid = verifying_key.verify(signature_bytes, data_hash, hashfunc=hashlib.sha256)
        
        logger.debug(f"✅ Signature verification result: {is_valid}")
        return is_valid
        
    except Exception as e:
        logger.error(f"❌ ECDSA verification error: {e}")
        return False

def decrypt_sensor_data(encrypted_data, device_id):
    """Decrypt AES encrypted sensor data"""
    try:
        # Derive AES key from device_id (same as RPi)
        key = hashlib.sha256(device_id.encode()).digest()
        
        # Extract IV and ciphertext
        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]
        
        # Decrypt
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(ciphertext), AES.block_size)
        
        return json.loads(decrypted.decode())
        
    except Exception as e:
        logger.error(f"Decryption error: {e}")
        return None

def store_sensor_data(device_id, sensor_data):
    """Store sensor data in SQLite database"""
    conn = sqlite3.connect('iot_data.db')
    cursor = conn.cursor()
    
    # Generate data hash
    data_str = json.dumps(sensor_data, sort_keys=True)
    data_hash = hashlib.sha256(data_str.encode()).hexdigest()
    
    logger.debug(f"💾 Storing sensor data with hash: {data_hash[:16]}...")
    
    cursor.execute('''
        INSERT INTO sensor_data (device_id, temperature, humidity, water_level, distance, data_hash)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (
        device_id,
        sensor_data.get('temperature'),
        sensor_data.get('humidity'), 
        sensor_data.get('water_level'),
        sensor_data.get('distance'),
        data_hash
    ))
    
    conn.commit()
    conn.close()
    logger.info(f"✅ Sensor data stored in database for device: {device_id}")
    
def device_id_to_bytes32(device_id):
    """Convert device ID to proper bytes32 format for smart contract"""
    # Ensure device_id is a hex string
    if not isinstance(device_id, str):
        device_id = str(device_id)
    
    # If it's already a hex string of 32 bytes, return it
    try:
        device_id_bytes = bytes.fromhex(device_id)
        if len(device_id_bytes) > 32:
            return device_id_bytes[:32]
        return device_id_bytes.ljust(32, b'\0')
    except ValueError:
        # If not a valid hex, hash the string
        return hashlib.sha256(device_id.encode()).digest()

def bytes32_to_device_id(bytes32_value):
    """Convert bytes32 back to device ID (for logging/display only)"""
    return bytes32_value.hex()

def estimate_gas_with_buffer(contract_function, account_address, buffer_multiplier=1.5, max_gas_limit=8000000):
    """
    Estimate gas for a contract function with safety buffer
    
    Args:
        contract_function: The contract function to estimate gas for
        account_address: Address of the account that will send the transaction
        buffer_multiplier: Multiplier for safety buffer (default 1.5 = 50% extra)
        max_gas_limit: Maximum gas limit to prevent excessive gas usage
    
    Returns:
        int: Estimated gas limit with buffer
    """
    try:
        # Estimate gas for the function
        estimated_gas = contract_function.estimate_gas({'from': account_address})
        
        # Apply safety buffer
        gas_with_buffer = int(estimated_gas * buffer_multiplier)
        
        # Ensure we don't exceed maximum gas limit
        final_gas = min(gas_with_buffer, max_gas_limit)
        
        logger.info(f"⛽ Gas estimation: Base={estimated_gas}, With buffer={gas_with_buffer}, Final={final_gas}")
        
        return final_gas
        
    except Exception as e:
        logger.warning(f"⚠️ Gas estimation failed: {e}")
        logger.info("🔄 Falling back to default gas limit")
        # Fallback to a reasonable default if estimation fails
        return 900000

def log_to_blockchain(device_id, sensor_data):
    """Log data hash to blockchain"""
    try:
        logger.info(f"⛓️ Logging data to blockchain for device: {device_id}")
        
        # Generate data hash
        data_str = json.dumps(sensor_data, sort_keys=True)
        data_hash = hashlib.sha256(data_str.encode()).digest()
        
        logger.debug(f"🔍 Data hash generated: {data_hash.hex()[:16]}...")
        
        # Convert device ID to bytes32
        device_id_bytes32 = device_id_to_bytes32(device_id)
        
        # Send transaction
        account = w3.eth.account.from_key(config['private_key'])
        logger.debug(f"👤 Using account: {account.address}")
        
        # Build transaction with automatic gas estimation
        try:
            nonce = w3.eth.get_transaction_count(account.address)
            logger.debug(f"🔢 Transaction nonce: {nonce}")
            
            # Create the contract function for gas estimation
            contract_function = contract.functions.logData(
                device_id_bytes32,
                data_hash
            )
            
            # Estimate gas with buffer
            estimated_gas = estimate_gas_with_buffer(contract_function, account.address)
            
            transaction = contract_function.build_transaction({
                'from': account.address,
                'gas': estimated_gas,
                'gasPrice': w3.to_wei(config['network']['gas_price'], 'gwei'),
                'nonce': nonce
            })
            
            # Sign and send
            signed_txn = w3.eth.account.sign_transaction(transaction, config['private_key'])
            tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
            
            logger.info(f"✅ Data logged to blockchain for device {device_id}")
            logger.info(f"📄 Transaction hash: {tx_hash.hex()}")
            
            # Update database with success
            conn = sqlite3.connect('iot_data.db')
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE sensor_data SET blockchain_logged = TRUE 
                WHERE device_id = ? AND data_hash = ?
            ''', (device_id, data_hash.hex()))
            conn.commit()
            conn.close()
            
            logger.info(f"✅ Database updated with blockchain confirmation")
            
        except Exception as tx_error:
            logger.error(f"❌ Transaction failed: {tx_error}")
            # You could implement retry logic here
            
    except Exception as e:
        logger.error(f"❌ Failed to log to blockchain: {e}")

def process_heartbeat(payload):
    """Process device heartbeat messages"""
    try:
        data = json.loads(payload)
        device_id = data['device_id']
        logger.info(f"💓 Heartbeat received from device: {device_id}")
        logger.debug(f"📊 Heartbeat data: {data}")
        conn = sqlite3.connect('iot_data.db')
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO device_logs (device_id, action, details)
            VALUES (?, ?, ?)
        ''', (device_id, 'heartbeat', json.dumps(data)))
        conn.commit()
        conn.close()
        logger.debug(f"✅ Heartbeat logged for device: {device_id}")

        # After heartbeat, fetch OpenWeatherMap data for Bengaluru and store as sensor data
        import requests
        weather_url = "https://api.openweathermap.org/data/2.5/weather?q=Bengaluru&appid=71ed2650c5054f050f9540edbcf3e4a1&units=metric"
        try:
            resp = requests.get(weather_url, timeout=10)
            weather = resp.json()
            temperature = weather['main']['temp']
            humidity = weather['main']['humidity']
            # Use rainfall as water_level if available, else use humidity
            water_level = weather.get('rain', {}).get('1h', humidity)
            # Generate a more realistic distance value between 25 and 50 cm
            distance = round(25 + (25 * (humidity / 100)), 2)
            sensor_data = {
                'device_id': device_id,
                'timestamp': datetime.now().isoformat(),
                'temperature': round(temperature, 2),
                'humidity': round(humidity, 2),
                'water_level': round(water_level, 2),
                'distance': distance
            }
            store_sensor_data(device_id, sensor_data)
            logger.info(f"✅ Weather data stored for {device_id}: {sensor_data}")
        except Exception as e:
            logger.error(f"❌ Failed to fetch/store weather data: {e}")
    except Exception as e:
        logger.error(f"❌ Error processing heartbeat: {e}")

# Flask Routes
@app.route('/')
def index():
    """Home page"""
    return render_template('index.html')


# --- Face/Liveness Import Setup ---
# Add the parent directory of face_recognition_and_liveness to sys.path for both runtime and editor
import sys
import os
face_parent_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'face-recognition-with-liveness-web-login'))
if face_parent_path not in sys.path:
    sys.path.insert(0, face_parent_path)
# Now import using the full package path
from face_recognition_and_liveness.face_liveness_detection.face_recognition_liveness_app import recognition_liveness

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        # Use the same logic as the original face_recognition_with_liveness_web_login/app.py
        # Check username/password in DB or hardcoded for now
        # For demo, use sarthak/123456789 or admin/admin123, or extend as needed
        valid_users = [
            {'username': 'sarthak', 'password': '123456789'},
            {'username': 'admin', 'password': 'admin123'}
        ]
        user = next((u for u in valid_users if u['username'] == username and u['password'] == password), None)
        if user:
            # Run face/liveness detection
            detected_name, label_name = recognition_liveness(
                os.path.join('..', 'face-recognition-with-liveness-web-login', 'face_recognition_and_liveness', 'face_liveness_detection', 'liveness.model.h5'),
                os.path.join('..', 'face-recognition-with-liveness-web-login', 'face_recognition_and_liveness', 'face_liveness_detection', 'label_encoder.pickle'),
                os.path.join('..', 'face-recognition-with-liveness-web-login', 'face_recognition_and_liveness', 'face_liveness_detection', 'face_detector'),
                os.path.join('..', 'face-recognition-with-liveness-web-login', 'face_recognition_and_liveness', 'face_recognition', 'encoded_faces.pickle'),
                confidence=0.5
            )
            logger.info(f"[DEBUG] Face login: username={username}, detected_name={detected_name}, label_name={label_name}")
            if detected_name and detected_name.strip().lower() == username.strip().lower() and label_name == 'real':
                session['admin'] = True  # Always set 'admin' session key for admin access
                logger.info(f"[DEBUG] Face authentication success for {username}, redirecting to admin.")
                return redirect(url_for('admin'))
            else:
                logger.warning(f"[DEBUG] Face authentication failed: username={username}, detected_name={detected_name}, label_name={label_name}")
                return render_template('login.html', error=f"Face authentication failed for {username}. Please try again.")
        else:
            return render_template('login.html', error="Invalid username or password")
    return render_template('login.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if username == 'sarthak' and password == '123456789':
            session['sarthak'] = True
            return redirect(url_for('admin'))
        else:
            return render_template('login.html', error="Invalid username or password")
    
    return render_template('login.html')

@app.route('/admin')
def admin():
    if 'admin' not in session:
        return redirect(url_for('admin_login'))
    return render_template('admin.html')

@app.route('/admin/logout')
def admin_logout():
    session.pop('admin_logged_in', None)
    flash('Logged out successfully', 'success')
    return redirect(url_for('index'))

# Add this new route after the existing register_device route

@app.route('/admin/unregister')
def admin_unregister():
    """Admin page for device unregistration"""
    if 'sarthak' not in session:
        return redirect(url_for('admin_login'))
    return render_template('unregister_device.html')

@app.route('/api/unregister_device', methods=['POST'])
def unregister_device():
    """API endpoint to unregister device from blockchain"""
    try:
        data = request.json
        
        if not data or 'device_id' not in data:
            logger.error("❌ Missing device_id in request")
            return jsonify({
                'success': False,
                'error': "Missing device_id parameter"
            }), 400
        
        device_id = data['device_id']
        logger.info(f"🗑️ Device unregistration request for: {device_id}")
        
        # Validate device ID
        if not device_id or len(device_id.strip()) == 0:
            logger.error("❌ Invalid device_id provided")
            return jsonify({
                'success': False,
                'error': "Invalid device_id provided"
            }), 400
        
        # Convert device ID to bytes32 hash
        device_id_bytes32 = device_id_to_bytes32(device_id)
        
        # Check if device exists before attempting to unregister
        try:
            existing_device = contract.functions.getDevice(device_id_bytes32).call()
            logger.info(f"✅ Device {device_id} found, proceeding with unregistration")
        except Exception as e:
            logger.error(f"❌ Device {device_id} not found in blockchain: {e}")
            return jsonify({
                'success': False,
                'error': f"Device not found: {device_id}"
            }), 404
        
        # Build and send unregister transaction
        account = w3.eth.account.from_key(config['private_key'])
        nonce = w3.eth.get_transaction_count(account.address)
        
        logger.debug(f"👤 Using account: {account.address}")
        logger.debug(f"🔢 Transaction nonce: {nonce}")
        
        # Create the contract function for gas estimation
        contract_function = contract.functions.unregisterDevice(device_id_bytes32)
        
        # Estimate gas with buffer
        estimated_gas = estimate_gas_with_buffer(contract_function, account.address)
        
        transaction = contract_function.build_transaction({
            'from': account.address,
            'gas': estimated_gas,
            'gasPrice': w3.to_wei(config['network']['gas_price'], 'gwei'),
            'nonce': nonce
        })
        
        # Sign and send transaction
        signed_txn = w3.eth.account.sign_transaction(transaction, config['private_key'])
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        
        logger.info(f"✅ Device {device_id} unregistered successfully")
        logger.info(f"📄 Unregistration transaction: {tx_hash.hex()}")
        
        # Log the unregistration action
        conn = sqlite3.connect('iot_data.db')
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO device_logs (device_id, action, details)
            VALUES (?, ?, ?)
        ''', (device_id, 'unregistered', f"Device unregistered via blockchain. TX: {tx_hash.hex()}"))
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'tx_hash': tx_hash.hex(),
            'device_id': device_id,
            'device_id_hash': device_id_bytes32.hex(),
            'message': 'Device unregistered successfully'
        })
        
    except Exception as e:
        logger.error(f"❌ Device unregistration error: {e}")
        return jsonify({
            'success': False,
            'error': f"Unregistration failed: {str(e)}"
        }), 500

# Add this new route for device list API (optional, for future use)
@app.route('/api/devices/list')
def get_devices_list():
    """Get list of all registered devices from blockchain"""
    try:
        logger.info("📋 Fetching devices list from blockchain")
        
        # Get device count first
        device_count = contract.functions.getDeviceCount().call()
        logger.info(f"📊 Total devices in blockchain: {device_count}")
        
        if device_count == 0:
            return jsonify({
                'success': True,
                'devices': [],
                'total_count': 0
            })
        
        # Get all device IDs
        device_ids = contract.functions.getAllDevices().call()
        
        devices_info = []
        for device_id_bytes32 in device_ids:
            try:
                device_info = contract.functions.getDevice(device_id_bytes32).call()
                devices_info.append({
                    'device_id_hash': device_id_bytes32.hex(),
                    'public_key_x': device_info[1].hex(),
                    'public_key_y': device_info[2].hex(),
                    'mac_address_hash': device_info[3].hex(),
                    'firmware_hash': device_info[4].hex(),
                    'is_active': device_info[5],
                    'registered_at': device_info[6],
                    'registered_by': device_info[7]
                })
            except Exception as e:
                logger.error(f"❌ Error getting device info for {device_id_bytes32.hex()}: {e}")
                continue
        
        logger.info(f"✅ Retrieved {len(devices_info)} devices")
        
        return jsonify({
            'success': True,
            'devices': devices_info,
            'total_count': len(devices_info)
        })
        
    except Exception as e:
        logger.error(f"❌ Error fetching devices list: {e}")
        return jsonify({
            'success': False,
            'error': f"Failed to fetch devices: {str(e)}"
        }), 500

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/connections')
def connections():
    return render_template('connections.html')

@app.route('/api/sensor_data')
def get_sensor_data():
    """API endpoint to get latest sensor data"""
    logger.debug("📊 API request: Getting sensor data")
    conn = sqlite3.connect('iot_data.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT device_id, temperature, humidity, water_level, distance, timestamp
        FROM sensor_data 
        ORDER BY timestamp DESC 
        LIMIT 100
    ''')
    data = []
    for row in cursor.fetchall():
        data.append({
            'device_id': row[0],
            'temperature': row[1],
            'humidity': row[2],
            'water_level': row[3],
            'distance': row[4],
            'timestamp': row[5]
        })
    conn.close()
    logger.info(f"✅ API response: Returning {len(data)} sensor data records")
    if len(data) == 0:
        # Print encrypted data to terminal for demonstration
        try:
            from Crypto.Cipher import AES
            from Crypto.Util.Padding import pad
            import hashlib
            import json as _json
            key = hashlib.sha256("demo_device_id".encode()).digest()
            iv = b'0'*16
            sample = {'temperature': 25, 'humidity': 60, 'water_level': 0, 'distance': 1}
            data_bytes = _json.dumps(sample).encode()
            cipher = AES.new(key, AES.MODE_CBC, iv)
            encrypted = iv + cipher.encrypt(pad(data_bytes, AES.block_size))
            print(f"[DEMO] Encrypted sensor data: {encrypted.hex()}")
        except Exception as e:
            print(f"[DEMO] Encryption error: {e}")
    return jsonify(data)

# Add these validation functions to app2.py

def validate_hex_string(hex_str, expected_length):
    """Validate hex string format and length"""
    try:
        # Remove '0x' prefix if present
        if hex_str.startswith('0x'):
            hex_str = hex_str[2:]
        
        # Check if it's valid hex
        bytes.fromhex(hex_str)
        
        # Check length
        if len(hex_str) != expected_length:
            return False, f"Expected {expected_length} hex characters, got {len(hex_str)}"
        
        return True, hex_str
    except ValueError:
        return False, "Invalid hex string format"

def validate_device_registration_data(data):
    """Validate device registration data before blockchain submission"""
    required_fields = ['device_id', 'public_key_x', 'public_key_y', 'mac_address_hash', 'firmware_hash']
    
    # Check required fields
    for field in required_fields:
        if field not in data:
            return False, f"Missing required field: {field}"
    
    # Validate device_id
    device_id = data['device_id']
    if not device_id or len(device_id) < 5:
        return False, "Device ID must be at least 5 characters long"
    
    # Validation function for hex strings
    def validate_hex_bytes32(hex_str, field_name):
        try:
            # Remove '0x' prefix if present
            if hex_str.startswith('0x'):
                hex_str = hex_str[2:]
            
            # Validate hex string
            bytes.fromhex(hex_str)
            
            # Ensure exactly 64 hex characters (32 bytes)
            if len(hex_str) != 64:
                return False, f"{field_name} must be exactly 64 hex characters (32 bytes)"
            
            return True, hex_str
        except ValueError:
            return False, f"Invalid hex format for {field_name}"
    
    # Validate each field
    validation_fields = [
        ('public_key_x', data['public_key_x'], "Public Key X"),
        ('public_key_y', data['public_key_y'], "Public Key Y"),
        ('mac_address_hash', data['mac_address_hash'], "MAC Address Hash"),
        ('firmware_hash', data['firmware_hash'], "Firmware Hash")
    ]
    
    for field_key, field_value, field_name in validation_fields:
        is_valid, result = validate_hex_bytes32(field_value, field_name)
        if not is_valid:
            return False, result
    
    return True, "Validation passed"

@app.route('/api/register_device', methods=['POST'])
def register_device():
    """API endpoint to register device on blockchain"""
    try:
        data = request.json
        
        # Validate input data
        is_valid, validation_message = validate_device_registration_data(data)
        if not is_valid:
            logger.error(f"❌ Validation failed: {validation_message}")
            return jsonify({
                'success': False,
                'error': f"Validation error: {validation_message}"
            }), 400
        
        device_id = data['device_id']
        logger.info(f"🔐 Device registration request for: {device_id}")
        
        # Convert device ID to bytes32
        device_id_bytes32 = device_id_to_bytes32(device_id)
        
        # Check if device is already registered
        try:
            existing_device = contract.functions.getDevice(device_id_bytes32).call()
            logger.warning(f"⚠️ Device {device_id} is already registered")
            return jsonify({
                'success': False,
                'error': "Device is already registered"
            }), 409
        except:
            # Device doesn't exist, proceed with registration
            pass
        
        # Convert hex strings to bytes
        pub_key_x = bytes.fromhex(data['public_key_x'])
        pub_key_y = bytes.fromhex(data['public_key_y'])
        mac_hash = bytes.fromhex(data['mac_address_hash'])
        firmware_hash = bytes.fromhex(data['firmware_hash'])
        
        # Build and send transaction
        account = w3.eth.account.from_key(config['private_key'])
        nonce = w3.eth.get_transaction_count(account.address)
        
        # Create the contract function for gas estimation
        contract_function = contract.functions.registerDevice(
            device_id_bytes32,
            pub_key_x,
            pub_key_y,
            mac_hash,
            firmware_hash
        )
        
        # Estimate gas with buffer
        estimated_gas = estimate_gas_with_buffer(contract_function, account.address)
        
        transaction = contract_function.build_transaction({
            'from': account.address,
            'gas': estimated_gas,
            'gasPrice': w3.to_wei(config['network']['gas_price'], 'gwei'),
            'nonce': nonce
        })
        
        signed_txn = w3.eth.account.sign_transaction(transaction, config['private_key'])
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        
        logger.info(f"✅ Device {device_id} registered successfully")
        logger.info(f"📄 Registration transaction: {tx_hash.hex()}")
        
        return jsonify({
            'success': True,
            'tx_hash': tx_hash.hex(),
            'device_id': device_id,
            'device_id_hash': device_id_bytes32.hex(),
            'message': 'Device registered successfully'
        })
        
    except Exception as e:
        logger.error(f"❌ Device registration error: {e}")
        return jsonify({
            'success': False,
            'error': f"Registration failed: {str(e)}"
        }), 500

@app.route('/api/device_status/<device_id>')
def get_device_status(device_id):
    """Get device status from blockchain"""
    try:
        logger.info(f"🔍 Checking device status for: {device_id}")
        
        # Convert device ID to bytes32 hash
        device_id_bytes32 = device_id_to_bytes32(device_id)
        
        # Get device info from blockchain
        device_info = contract.functions.getDevice(device_id_bytes32).call()
        
        # Extract public key coordinates as hex for display
        pub_key_x_hex = device_info[1].hex()
        pub_key_y_hex = device_info[2].hex()
        
        status_data = {
            'device_id': device_id,
            'device_id_hash': device_id_bytes32.hex(),
            'public_key_x': pub_key_x_hex,
            'public_key_y': pub_key_y_hex,
            'mac_address_hash': device_info[3].hex(),
            'firmware_hash': device_info[4].hex(),
            'is_active': device_info[5],
            'registered_at': device_info[6],
            'registered_by': device_info[7]
        }
        
        logger.info(f"✅ Device status retrieved: Active={device_info[5]}")
        
        return jsonify(status_data)
        
    except Exception as e:
        logger.error(f"❌ Error getting device status for {device_id}: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/logs')
def get_logs():
    """Get system logs"""
    logger.debug("📊 API request: Getting system logs")
    
    conn = sqlite3.connect('iot_data.db')
    cursor = conn.cursor()
    
    # Get device logs
    cursor.execute('''
        SELECT device_id, action, details, timestamp
        FROM device_logs 
        ORDER BY timestamp DESC 
        LIMIT 50
    ''')
    device_logs = cursor.fetchall()
    
    # Get MQTT logs
    cursor.execute('''
        SELECT device_id, message_type, raw_message, timestamp
        FROM mqtt_logs 
        ORDER BY timestamp DESC 
        LIMIT 50
    ''')
    mqtt_logs = cursor.fetchall()
    
    conn.close()
    
    logger.info(f"✅ API response: Returning {len(device_logs)} device logs and {len(mqtt_logs)} MQTT logs")
    
    return jsonify({
        'device_logs': device_logs,
        'mqtt_logs': mqtt_logs
    })

if __name__ == '__main__':
    logger.info("🚀 Initializing IoT Sensor Hub...")
    
    # Initialize database
    logger.info("💾 Initializing database...")
    init_database()
    logger.info("✅ Database initialized")

    # Setup MQTT
    logger.info("📡 Setting up MQTT client...")
    mqtt_client.on_connect = on_connect
    mqtt_client.on_message = on_message
    
    logger.info(f"🔗 Connecting to MQTT broker: {config['mqtt_broker']}:{config['mqtt_port']}")
    mqtt_client.connect(config['mqtt_broker'], config['mqtt_port'], 60)
    mqtt_client.loop_start()
    logger.info("✅ MQTT client started")

    logger.info("🌐 Starting Flask web server...")
    logger.info("🎯 Dashboard available at: http://localhost:5000")
    logger.info("🔧 Admin panel available at: http://localhost:5000/admin")
    
    app.run(host='0.0.0.0', port=5000, debug=True)