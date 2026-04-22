# Redis configuration
REDIS_HOST = "redis"
REDIS_PORT = 6379

# Process simulation constants
SETPOINT = 21.0  # °C target
WARN_TEMP = 24.0
CRIT_TEMP = 26.0
CAPACITY_KW = 120.0

# Modbus Constants
MODBUS_DATA_UPDATE_FREQUENCY = 2  # Reduced to 2s for timeout
NUM_SENSORS = 10
BLOCK_SIZE = 100
MODBUS_PORT = 502
MODBUS_HOST = "0.0.0.0"
RETRY_DELAY = 5  # seconds
MAX_RETRIES = 3
