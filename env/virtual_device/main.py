import os
import redis
import threading
import time
import logging

from epms import start_epms_server, update_epms
from cooling import start_cooling_server, update_cooling
from bms import start_bms_server, update_bms

import config as cfg

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(module)s - %(funcName)s - %(message)s",
)
log = logging.getLogger(__name__)

if __name__ == "__main__":
    try:
        version = os.environ["VERSION"]

        # Start Redis client for backend data management
        r = redis.Redis(host=cfg.REDIS_HOST, port=cfg.REDIS_PORT, decode_responses=True)

        if version == "EPMS":
            log.info("Starting EPMS Server...")
            modbus_thread = threading.Thread(target=start_epms_server, daemon=True)
        elif version == "COOLING":
            log.info("Starting Cooling Server...")
            modbus_thread = threading.Thread(target=start_cooling_server, daemon=True)
        elif version == "BMS":
            log.info("Starting BMS Server...")
            modbus_thread = threading.Thread(target=start_bms_server, daemon=True)

        # Start the Modbus server in a separate thread
        modbus_thread.start()

        # Periodically update registers
        while True:
            if version == "EPMS":
                update_epms(r)  # Pass Redis client to update_registers
            elif version == "COOLING":
                update_cooling(r)  # Pass Redis client to update_registers
            elif version == "BMS":
                update_bms(r)  # Pass Redis client to update_registers
            time.sleep(
                cfg.MODBUS_DATA_UPDATE_FREQUENCY
            )  # Control update frequency here

    except KeyboardInterrupt:
        print("Stopping server...")
    except Exception as e:
        log.error(f"An unexpected error occurred: {e}")
