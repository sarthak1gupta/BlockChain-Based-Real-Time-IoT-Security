import json
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
import paho.mqtt.client as mqtt

class SensorDevice:
    def encrypt_data(self, data_dict):
        key = hashlib.sha256(self.device_id.encode()).digest()
        iv = get_random_bytes(16)
        data_bytes = json.dumps(data_dict).encode()
        cipher = AES.new(key, AES.MODE_CBC, iv)
        ciphertext = cipher.encrypt(pad(data_bytes, AES.block_size))
        encrypted = iv + ciphertext
        return encrypted

    def sign_data(self, data_bytes):
        data_hash = hashlib.sha256(data_bytes).digest()
        signature = self.private_key.sign(data_hash, hashfunc=hashlib.sha256)
        return signature.hex()

    def collect_and_send_sensor_data(self):
        sensor_data = self.collect_sensor_data()
        encrypted_data = self.encrypt_data(sensor_data)
        signature = self.sign_data(encrypted_data)

        # Validate lengths before sending
        assert len(signature) == 128
        assert len(encrypted_data.hex()) % 2 == 0

        payload = {
            "device_id": self.device_id,
            "encrypted_data": encrypted_data.hex(),
            "signature": signature
        }

        self.mqtt_client.publish("iot/sensor/data", json.dumps(payload))
import json
import time
import hashlib
import uuid
import socket
import platform
import threading
from datetime import datetime
import paho.mqtt.client as mqtt
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes
import ecdsa
from ecdsa import SigningKey, SECP256k1
import binascii
import logging
import random
import string
import logging.handlers
import sys
import os

# Sensor imports
try:
    import adafruit_dht
    import board
    DHT_AVAILABLE = True
except ImportError:
    print("DHT sensor library not available - using mock data")
    DHT_AVAILABLE = False

try:
    import RPi.GPIO as GPIO
    import time
    GPIO_AVAILABLE = True
except ImportError:
    print("RPi.GPIO not available - using mock data")
    GPIO_AVAILABLE = False

# Enhanced Logging Configuration
def setup_comprehensive_logging():
    """Set up comprehensive logging with multiple handlers"""
    # Create logs directory if it doesn't exist
    log_dir = 'logs'
    os.makedirs(log_dir, exist_ok=True)

    # Configure root logger
    logger = logging.getLogger()
    logger.setLevel(logging.DEBUG)

    # Console Handler - Colorful and detailed
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_formatter = logging.Formatter(
        '%(asctime)s | %(levelname)8s | %(name)20s | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    console_handler.setFormatter(console_formatter)

    # File Handler - Comprehensive logging
    file_handler = logging.handlers.RotatingFileHandler(
        os.path.join(log_dir, 'rpi_client.log'),
        maxBytes=10*1024*1024,  # 10 MB
        backupCount=5
    )
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(
        '%(asctime)s | %(levelname)8s | %(name)20s | %(filename)s:%(lineno)d | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    file_handler.setFormatter(file_formatter)

    # Error File Handler - Separate error tracking
    error_handler = logging.FileHandler(os.path.join(log_dir, 'rpi_client_errors.log'))
    error_handler.setLevel(logging.ERROR)
    error_formatter = logging.Formatter(
        '%(asctime)s | %(levelname)8s | %(name)20s | %(filename)s:%(lineno)d | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    error_handler.setFormatter(error_formatter)

    # Add handlers to logger
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    logger.addHandler(error_handler)

    return logger

# Global logger setup
logger = setup_comprehensive_logging()

class DeviceRegistrationError(Exception):
    """Custom exception for device registration errors"""
    def __init__(self, message, error_code=None):
        self.message = message
        self.error_code = error_code
        super().__init__(self.message)

class IoTSensorDevice:
    def __init__(self, config_file='config.json'):
        logger.info("🚀 Initializing IoT Sensor Device...")
        
        # Load configuration
        logger.info("📋 Loading configuration...")
        with open(config_file, 'r') as f:
            self.config = json.load(f)
        logger.info(f"✅ Configuration loaded from {config_file}")
        
        # Device identification
        logger.info("🔍 Generating device identification...")
        self.device_id = self.generate_device_id()
        self.mac_address = self.get_mac_address()
        
        # Generate ECDSA key pair
        logger.info("🔐 Generating ECDSA key pair...")
        self.private_key = SigningKey.generate(curve=SECP256k1)
        self.public_key = self.private_key.get_verifying_key()
        
        # Modify public key generation to ensure 32-byte representation
        pub_key_point = self.public_key.pubkey.point
        pub_key_x_int = pub_key_point.x()
        pub_key_y_int = pub_key_point.y()
        
        # Ensure exactly 32 bytes, pad or truncate
        self.public_key_x_bytes = pub_key_x_int.to_bytes(32, byteorder='big')
        self.public_key_y_bytes = pub_key_y_int.to_bytes(32, byteorder='big')
        
        # Hex representation for display and transmission
        self.public_key_x = self.public_key_x_bytes.hex()
        self.public_key_y = self.public_key_y_bytes.hex()
        
        # MAC address hash generation
        self.mac_address_hash = hashlib.sha256(self.mac_address.encode()).digest()
        
        # Firmware hash generation with more deterministic approach
        logger.info("📄 Generating firmware hash...")
        self.firmware_hash = self.generate_firmware_hash()
        
        # AES encryption key (derived from device_id)
        self.aes_key = hashlib.sha256(self.device_id.encode()).digest()
        logger.info(f"🔑 AES key derived from device ID")
        
        # Sensor pin configuration
        self.DHT_PIN = 4  # GPIO pin for DHT11
        self.TRIG_PIN = 18  # Ultrasonic trigger pin
        self.ECHO_PIN = 24  # Ultrasonic echo pin
        self.WATER_LEVEL_PIN = 2  # Water level sensor pin (analog)
        
        # Initialize DHT sensor
        self.setup_sensors()
        
        # MQTT setup - Fix for deprecation warning
        logger.info("📡 Setting up MQTT client...")
        self.mqtt_client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
        self.mqtt_client.on_connect = self.on_connect
        self.mqtt_client.on_disconnect = self.on_disconnect
        
        # Data collection interval (5 seconds for testing)
        self.collection_interval = 5  # Reduced for better testing
        logger.info(f"⏱️ Data collection interval: {self.collection_interval} seconds")
        
        # Running flag
        self.running = False
        
        # Enhanced registration logging
        self.log_device_registration_details()
        
        logger.info("✅ IoT Sensor Device initialized successfully")
    
    def setup_sensors(self):
        """Initialize all sensors"""
        logger.info("🔧 Initializing sensors...")
        
        # Initialize DHT sensor
        if DHT_AVAILABLE:
            try:
                # Map GPIO pin to board pin (GPIO4 = board.D4)
                dht_board_pin = getattr(board, f'D{self.DHT_PIN}', None)
                if dht_board_pin:
                    self.dht_sensor = adafruit_dht.DHT11(dht_board_pin)
                    logger.info(f"✅ DHT11 sensor initialized on GPIO{self.DHT_PIN}")
                else:
                    logger.warning(f"⚠️ Board pin D{self.DHT_PIN} not found, using mock data")
                    self.dht_sensor = None
            except Exception as e:
                logger.error(f"❌ Failed to initialize DHT sensor: {e}")
                self.dht_sensor = None
        else:
            logger.warning("⚠️ DHT sensor library not available, using mock data")
            self.dht_sensor = None
        
        # Initialize GPIO
        if GPIO_AVAILABLE:
            try:
                GPIO.setmode(GPIO.BCM)
                GPIO.setup(self.TRIG_PIN, GPIO.OUT)
                GPIO.setup(self.ECHO_PIN, GPIO.IN)
                GPIO.setup(self.WATER_LEVEL_PIN, GPIO.IN)
                logger.info(f"✅ GPIO pins initialized - TRIG:{self.TRIG_PIN}, ECHO:{self.ECHO_PIN}, WATER:{self.WATER_LEVEL_PIN}")
            except Exception as e:
                logger.error(f"❌ Failed to initialize GPIO: {e}")
        else:
            logger.warning("⚠️ RPi.GPIO not available, using mock sensor data")
    
    def generate_device_id(self):
        """Generate unique device ID based on hardware info and random string"""
        mac = self.get_mac_address()
        rand_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))
        device_string = f"{mac}_{rand_suffix}"
        device_hash = hashlib.sha256(device_string.encode()).digest()[:16]  # First 16 bytes
        return device_hash.hex()
    
    def get_mac_address(self):
        """Get MAC address of the device"""
        mac = ':'.join(['{:02x}'.format((uuid.getnode() >> ele) & 0xff) 
                       for ele in range(0,8*6,8)][::-1])
        return mac
    
    def generate_firmware_hash(self):
        """Generate firmware hash with more deterministic approach"""
        firmware_info = {
            'version': '1.0.0',
            'build_date': '2024-01-01',
            'platform': platform.platform(),
            'python_version': platform.python_version()
        }
        firmware_string = json.dumps(firmware_info, sort_keys=True)
        return hashlib.sha256(firmware_string.encode()).digest()
    
    def on_connect(self, client, userdata, flags, rc):
        """MQTT connection callback"""
        if rc == 0:
            logger.info("✅ Connected to MQTT broker successfully")
        else:
            logger.error(f"❌ Failed to connect to MQTT broker: {rc}")
    
    def on_disconnect(self, client, userdata, rc):
        """MQTT disconnection callback"""
        logger.warning("⚠️ Disconnected from MQTT broker")
        if rc != 0:
            logger.error(f"❌ Unexpected disconnection: {rc}")
    
    def read_dht11_sensor(self):
        """Read temperature and humidity from DHT11"""
        logger.debug("🌡️ Reading DHT11 sensor...")
        
        if self.dht_sensor:
            try:
                # Read sensor data with retry mechanism
                max_retries = 3
                for attempt in range(max_retries):
                    try:
                        temperature = self.dht_sensor.temperature
                        humidity = self.dht_sensor.humidity
                        
                        if temperature is not None and humidity is not None:
                            logger.debug(f"✅ DHT11 reading: {temperature}°C, {humidity}%")
                            return temperature, humidity
                        
                    except RuntimeError as e:
                        # DHT sensors often throw RuntimeError for checksum errors
                        if attempt < max_retries - 1:
                            logger.debug(f"⚠️ DHT11 retry {attempt + 1}/{max_retries}")
                            time.sleep(2)  # Wait before retry
                            continue
                        else:
                            logger.warning(f"⚠️ DHT11 reading failed after {max_retries} attempts: {e}")
                    except Exception as e:
                        logger.error(f"❌ DHT11 reading error: {e}")
                        break
                        
            except Exception as e:
                logger.error(f"❌ DHT11 sensor error: {e}")
        
        # Mock data if sensor not available or failed
        import random
        temperature = round(random.uniform(20.0, 35.0), 2)
        humidity = round(random.uniform(40.0, 80.0), 2)
        logger.debug(f"🎭 Using mock DHT11 data: {temperature}°C, {humidity}%")
        return temperature, humidity
    
    def read_ultrasonic_sensor(self):
        """Read distance from ultrasonic sensor"""
        logger.debug("📏 Reading ultrasonic sensor...")
        
        if GPIO_AVAILABLE:
            try:
                # Send trigger pulse
                GPIO.output(self.TRIG_PIN, True)
                time.sleep(0.00001)
                GPIO.output(self.TRIG_PIN, False)
                
                # Measure echo time
                start_time = time.time()
                stop_time = time.time()
                
                while GPIO.input(self.ECHO_PIN) == 0:
                    start_time = time.time()
                
                while GPIO.input(self.ECHO_PIN) == 1:
                    stop_time = time.time()
                
                # Calculate distance
                time_elapsed = stop_time - start_time
                distance = (time_elapsed * 34300) / 2  # Speed of sound = 343 m/s
                
                logger.debug(f"✅ Ultrasonic reading: {distance:.2f}cm")
                return round(distance, 2)
            except Exception as e:
                logger.error(f"❌ Ultrasonic sensor error: {e}")
        
        # Mock data
        import random
        distance = round(random.uniform(5.0, 200.0), 2)
        logger.debug(f"🎭 Using mock ultrasonic data: {distance}cm")
        return distance
    
    def read_water_level_sensor(self):
        """Read water level sensor (simulated analog reading)"""
        logger.debug("🌊 Reading water level sensor...")
        
        if GPIO_AVAILABLE:
            try:
                # In real implementation, you'd use an ADC like MCP3008
                # For simulation, we'll generate realistic water level data
                pass
            except Exception as e:
                logger.error(f"❌ Water level sensor error: {e}")
        
        # Mock data (0-100 representing percentage)
        import random
        water_level = round(random.uniform(0.0, 100.0), 2)
        logger.debug(f"🎭 Using mock water level data: {water_level}%")
        return water_level
    
    def collect_sensor_data(self):
        """Enhanced sensor data collection with detailed logging"""
        try:
            logger.info("📊 SENSOR DATA COLLECTION")
            logger.info("-" * 50)
            
            temperature, humidity = self.read_dht11_sensor()
            distance = self.read_ultrasonic_sensor()
            water_level = self.read_water_level_sensor()
            
            sensor_data = {
                'device_id': self.device_id,
                'timestamp': datetime.now().isoformat(),
                'temperature': temperature,
                'humidity': humidity,
                'water_level': water_level,
                'distance': distance,
                'mac_address_hash': self.mac_address_hash.hex(),
                'firmware_hash': self.firmware_hash.hex()
            }
            
            # Detailed sensor logging
            logger.info(f"🌡️ Temperature: {temperature}°C")
            logger.info(f"💧 Humidity: {humidity}%")
            logger.info(f"🌊 Water Level: {water_level}%")
            logger.info(f"📏 Distance: {distance}cm")
            logger.info("-" * 50)
            
            return sensor_data
            
        except Exception as e:
            logger.error(f"❌ Sensor Data Collection Error: {e}")
            raise DeviceRegistrationError(f"Sensor data collection failed: {e}")
    
    def encrypt_data(self, data):
        """Encrypt sensor data using AES"""
        try:
            logger.debug("🔐 Encrypting sensor data...")
            
            # Convert data to JSON string
            data_str = json.dumps(data, sort_keys=True)
            data_bytes = data_str.encode('utf-8')
            
            logger.debug(f"📄 Data size: {len(data_bytes)} bytes")
            
            # Generate random IV
            iv = get_random_bytes(16)
            
            # Encrypt data
            cipher = AES.new(self.aes_key, AES.MODE_CBC, iv)
            encrypted_data = cipher.encrypt(pad(data_bytes, AES.block_size))
            
            # Combine IV and encrypted data
            encrypted_message = iv + encrypted_data
            
            logger.debug(f"✅ Data encrypted - Total size: {len(encrypted_message)} bytes")
            return encrypted_message
            
        except Exception as e:
            logger.error(f"❌ Encryption error: {e}")
            return None
    
    def sign_data(self, data):
        """Sign data using ECDSA"""
        try:
            logger.debug("✍️ Signing encrypted data...")
            
            # Create hash of the data
            data_hash = hashlib.sha256(data).digest()
            
            # Sign the hash
            signature = self.private_key.sign(data_hash, hashfunc=hashlib.sha256)
            
            signature_hex = signature.hex()
            logger.debug(f"✅ Data signed - Signature: {signature_hex[:20]}...")
            return signature_hex
            
        except Exception as e:
            logger.error(f"❌ Signing error: {e}")
            return None
    
    def send_data_via_mqtt(self, encrypted_data, signature):
        """Enhanced MQTT data transmission with comprehensive logging"""
        try:
            logger.info("📡 MQTT DATA TRANSMISSION")
            logger.info("-" * 50)
            logger.info(f"📱 Device ID: {self.device_id}")
            logger.info(f"📦 Encrypted Data Size: {len(encrypted_data)} bytes")
            logger.info(f"✍️ Signature Length: {len(signature)} characters")
            
            topic = "iot/sensor/data"
            message = {
                'device_id': self.device_id,
                'encrypted_data': encrypted_data.hex(),
                'signature': signature,
                'timestamp': datetime.now().isoformat()
            }
            
            payload = json.dumps(message)
            logger.debug(f"📤 MQTT Payload (first 100 chars): {payload[:100]}...")
            
            result = self.mqtt_client.publish(topic, payload)
            
            if result.rc == mqtt.MQTT_ERR_SUCCESS:
                logger.info("✅ Data sent successfully to MQTT broker")
                logger.info(f"📊 Message ID: {result.mid}")
            else:
                error_msg = f"❌ MQTT Send Failed: Error Code {result.rc}"
                logger.error(error_msg)
                raise DeviceRegistrationError(error_msg, error_code=result.rc)
            
            logger.info("-" * 50)
            
        except Exception as e:
            logger.error(f"❌ MQTT Transmission Error: {e}")
            raise DeviceRegistrationError(f"MQTT transmission failed: {e}")
    
    def send_heartbeat(self):
        """Send periodic heartbeat"""
        try:
            logger.debug("💓 Sending heartbeat...")
            heartbeat = {
                'device_id': self.device_id,
                'timestamp': datetime.now().isoformat(),
                'status': 'active',
                'uptime': time.time() - self.start_time,
                'mac_address_hash': self.mac_address_hash.hex()  # Ensure hex string, not bytes
            }
            topic = "iot/device/heartbeat"
            payload = json.dumps(heartbeat)
            result = self.mqtt_client.publish(topic, payload)
            if result.rc == mqtt.MQTT_ERR_SUCCESS:
                logger.debug("✅ Heartbeat sent successfully")
            else:
                logger.warning(f"⚠️ Heartbeat send failed: {result.rc}")
        except Exception as e:
            logger.error(f"❌ Heartbeat error: {e}")
    
    def data_collection_loop(self):
        """Main data collection loop"""
        logger.info("🔄 Starting data collection loop...")
        logger.info(f"⏰ Collection interval: {self.collection_interval} seconds")
        
        iteration = 0
        
        while self.running:
            try:
                iteration += 1
                logger.info(f"\n{'='*60}")
                logger.info(f"📊 DATA COLLECTION CYCLE #{iteration}")
                logger.info(f"{'='*60}")
                
                # Collect sensor data
                logger.info("🔍 Step 1: Collecting sensor data...")
                sensor_data = self.collect_sensor_data()
                
                if sensor_data:
                    # Encrypt data
                    logger.info("🔐 Step 2: Encrypting data...")
                    encrypted_data = self.encrypt_data(sensor_data)
                    
                    if encrypted_data:
                        # Sign encrypted data
                        logger.info("✍️ Step 3: Signing data...")
                        signature = self.sign_data(encrypted_data)
                        
                        if signature:
                            # Send via MQTT
                            logger.info("📡 Step 4: Sending to MQTT broker...")
                            self.send_data_via_mqtt(encrypted_data, signature)
                            logger.info("✅ Data collection cycle completed successfully!")
                        else:
                            logger.error("❌ Failed to sign data")
                    else:
                        logger.error("❌ Failed to encrypt data")
                else:
                    logger.error("❌ Failed to collect sensor data")
                
                logger.info(f"⏱️ Waiting {self.collection_interval} seconds for next cycle...")
                time.sleep(self.collection_interval)
                
            except Exception as e:
                logger.error(f"❌ Error in data collection loop: {e}")
                logger.info("⏱️ Retrying in 5 seconds...")
                time.sleep(5)  # Wait before retrying
    
    def heartbeat_loop(self):
        """Heartbeat loop (every 30 seconds)"""
        logger.info("💓 Starting heartbeat loop...")
        
        while self.running:
            try:
                self.send_heartbeat()
                time.sleep(30)
            except Exception as e:
                logger.error(f"❌ Heartbeat loop error: {e}")
                time.sleep(5)
    
    def start(self):
        """Start the IoT device"""
        try:
            logger.info("🚀 Starting IoT sensor device...")
            
            # Connect to MQTT broker
            logger.info(f"🔗 Connecting to MQTT broker: {self.config['mqtt_broker']}:{self.config['mqtt_port']}")
            self.mqtt_client.connect(
                self.config['mqtt_broker'], 
                self.config['mqtt_port'], 
                60
            )
            self.mqtt_client.loop_start()
            logger.info("✅ MQTT connection established")
            
            # Set running flag
            self.running = True
            self.start_time = time.time()
            
            logger.info("📡 Device is now active and ready to send data")
            logger.info("💓 Heartbeat will be sent every 30 seconds")
            logger.info(f"📊 Sensor data will be collected every {self.collection_interval} seconds")
            
            # Start heartbeat thread
            heartbeat_thread = threading.Thread(target=self.heartbeat_loop)
            heartbeat_thread.daemon = True
            heartbeat_thread.start()
            logger.info("✅ Heartbeat thread started")
            
            # Start main data collection loop
            self.data_collection_loop()
            
        except KeyboardInterrupt:
            logger.info("\n🛑 Received interrupt signal (Ctrl+C)")
        except Exception as e:
            logger.error(f"❌ Error starting device: {e}")
        finally:
            self.stop()
    
    def stop(self):
        """Stop the IoT device"""
        logger.info("🛑 Stopping IoT sensor device...")
        
        self.running = False
        
        # Cleanup DHT sensor
        if self.dht_sensor:
            try:
                self.dht_sensor.exit()
                logger.debug("✅ DHT sensor cleaned up")
            except:
                pass
        
        # Disconnect MQTT
        try:
            self.mqtt_client.loop_stop()
            self.mqtt_client.disconnect()
            logger.info("✅ MQTT client disconnected")
        except:
            pass
        
        # Cleanup GPIO
        if GPIO_AVAILABLE:
            try:
                GPIO.cleanup()
                logger.info("✅ GPIO cleaned up")
            except:
                pass
        
        logger.info("✅ Device stopped successfully")
    
    def log_device_registration_details(self):
        """Log comprehensive device registration details with error tracking"""
        try:
            logger.info("🔐 DEVICE REGISTRATION DETAILS")
            logger.info("-" * 50)
            logger.info(f"📱 Device ID: {self.device_id}")
            logger.info(f"🔐 Public Key X (Hex): {self.public_key_x}")
            logger.info(f"🔐 Public Key Y (Hex): {self.public_key_y}")
            logger.info(f"🔧 MAC Address: {self.mac_address}")
            logger.info(f"🔍 MAC Address Hash: {self.mac_address_hash.hex()}")
            logger.info(f"📄 Firmware Hash: {self.firmware_hash.hex()}")
            logger.info("-" * 50)
        except Exception as e:
            logger.error(f"❌ Failed to log device registration details: {e}")
            raise DeviceRegistrationError(f"Logging error: {e}")
    
    @staticmethod
    def device_id_to_bytes32(device_id):
        """Convert device ID to proper bytes32 format for smart contract"""
        # Create a deterministic hash of the device ID
        device_hash = hashlib.sha256(device_id.encode()).digest()
        return device_hash  # This is exactly 32 bytes

    def print_device_info(self):
        """Print device information for admin registration"""
        # Use the static method properly
        device_id_hash = self.device_id_to_bytes32(self.device_id)

        print("\n" + "="*80)
        print("🔧 DEVICE REGISTRATION INFORMATION")
        print("="*80)
        print(f"📱 Device ID: {self.device_id}")
        print(f"🔍 Device ID Hash (for blockchain): {device_id_hash.hex()}")
        print(f"🔧 MAC Address: {self.mac_address}")
        print(f"🔍 MAC Address Hash: {self.mac_address_hash.hex()}")
        print(f"🔐 Public Key X: {self.public_key_x}")
        print(f"🔐 Public Key Y: {self.public_key_y}")
        print(f"📄 Firmware Hash: {self.firmware_hash.hex()}")
        print("="*80)
        print("💡 Use this information to register the device in admin panel")
        print("🌐 Admin panel: http://localhost:5000/admin")
        print("⚠️  IMPORTANT: Use the Device ID Hash for blockchain registration")
        print("="*80 + "\n")

def bytes32_to_device_id(bytes32_value):
    """Convert bytes32 back to device ID (for logging/display only)"""
    return bytes32_value.hex()

def main():
    """Main function"""
    try:
        logger.info("🎯 IoT Sensor Device - Main Program Starting...")
        
        # Create device instance
        logger.info("⚙️ Creating device instance...")
        device = IoTSensorDevice()
        
        # Print device info for registration
        device.print_device_info()
        
        # Wait for user confirmation
        print("📋 IMPORTANT: Please register this device in the admin panel before proceeding.")
        print("🔗 Go to: http://localhost:5000/admin")
        print("📝 Use the device information shown above to register the device.")
        print()
        
        input("✅ Press Enter after registering the device in admin panel...")
        
        # Start the device
        logger.info("🚀 Starting device operation...")
        device.start()
        
    except DeviceRegistrationError as dre:
        logger.error(f"🚨 Device Registration Error: {dre.message}")
        if dre.error_code:
            logger.error(f"Error Code: {dre.error_code}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"🚨 Unexpected Error: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()