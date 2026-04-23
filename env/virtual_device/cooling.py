import config as cfg
import math_helpers as mh

import redis
import math
import random
import logging
import time
from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusSlaveContext,
    ModbusServerContext,
)
from pymodbus.server.async_io import StartTcpServer
from pymodbus.device import ModbusDeviceIdentification
from pymodbus.exceptions import ConnectionException
from connection_tracker import (
    get_connection_count,
)  # noqa: F401 — installs patch on import

# Enable logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(module)s - %(funcName)s - %(message)s",
)
log = logging.getLogger(__name__)

# Initialize baseline data
current_hr = [0 for _ in range(cfg.NUM_SENSORS)]
current_ir = [0 for _ in range(cfg.NUM_SENSORS)]

# Create initial data blocks
holding_registers_data = current_hr + [0] * (cfg.BLOCK_SIZE - cfg.NUM_SENSORS)
input_registers_data = [0] * cfg.BLOCK_SIZE
coils_data = [False] * cfg.BLOCK_SIZE
discrete_inputs_data = [True] * cfg.BLOCK_SIZE

# Create data blocks
holding_registers = ModbusSequentialDataBlock(0, holding_registers_data)
input_registers = ModbusSequentialDataBlock(0, input_registers_data)
coils = ModbusSequentialDataBlock(0, coils_data)
discrete_inputs = ModbusSequentialDataBlock(0, discrete_inputs_data)

# Define the Modbus slave context.
# zero_mode=True: wire address == datablock index (no +1 PLC-style shim).
# Without this, clients reading HR[1] actually see block[2], shifting every
# value in the published register map down by one.
slave_context = ModbusSlaveContext(
    di=discrete_inputs,
    co=coils,
    hr=holding_registers,
    ir=input_registers,
    zero_mode=True,
)
context = ModbusServerContext(slaves=slave_context, single=True)


def start_cooling_server():
    """
    Start Modbus Server with retry mechanism.
    """
    identification = ModbusDeviceIdentification(
        info_name={
            "VendorName": "ControlCo",
            "ProductCode": "CoolSystem",
            "MajorMinorRevision": "v5.1",
            "ProductName": "CoolCooler",
        }
    )

    retries = 0
    while retries < cfg.MAX_RETRIES:
        try:
            log.info(
                f"Starting Modbus server on {cfg.MODBUS_HOST}:{cfg.MODBUS_PORT}..."
            )
            StartTcpServer(
                context=context,
                address=(cfg.MODBUS_HOST, cfg.MODBUS_PORT),
                identity=identification,
            )
            log.info("Modbus server started successfully.")
            return  # Exit the loop if successful

        except ConnectionRefusedError as e:
            log.error(f"Connection refused error: {e}. Retry in {cfg.RETRY_DELAY}s...")
            retries += 1
            time.sleep(cfg.RETRY_DELAY)
        except ConnectionException as e:
            log.error(f"Connection exception error: {e}. .")
        except Exception as e:
            log.error(
                f"Error starting Modbus server: {e}", exc_info=True
            )  # Log traceback
            retries += 1
            time.sleep(cfg.RETRY_DELAY)

    log.error("Max retries reached. Modbus server failed to start.")


def update_cooling(r):
    """
    Update Modbus registers with Cooling data.
    """
    log.info("Updating Modbus registers...")

    global first_run
    first_run = True

    # Read the inputs to determine how many CRAC units are online
    crac_online = get_register_value(
        "holding_registers", 1, 3
    )  # Read first 3 holding registers for CRAC status

    # Retrieve inlet temperature from BMS, default to 25.0 if not set
    inlet_temp = r.hget("BMS", "inlet_temp")
    if inlet_temp is not None:
        inlet_temp = float(inlet_temp)
    else:
        inlet_temp = 25.0

    # Sum the number of CRAC units that are online
    active = sum(crac_online)
    pid_error = inlet_temp - cfg.SETPOINT
    pid_output = mh.clamp(pid_error * 4.5, -100.0, 100.0)
    if active == 0:
        capacity = 0
    else:
        capacity = mh.clamp(30 + active * 22 + pid_output * 0.3, 0.0, 100.0)
    flow = mh.clamp(active * 45 + mh.noise(8, 5), 0.0, 180.0)

    # Update Redis with current process data
    process_data = {
        "active_units": active,
        "capacity_pct": capacity / 100.0,
    }

    r.hset("CRAC", mapping=process_data)

    # log.info(f"Active CRACs: {active}")
    # log.info(f"Inlet temperature: {inlet_temp}")
    # log.info(f"Setpoint: {cfg.SETPOINT}")
    # log.info(f"PID error: {pid_error}")
    # log.info(f"PID output: {pid_output}")
    # log.info(f"Capacity: {capacity}")
    # log.info(f"Flow: {flow}")

    # Scale for better resolution
    holding_registers_data[0] = int(active)
    holding_registers_data[1] = int(inlet_temp * 10)
    holding_registers_data[2] = int(pid_error * 100) & 0xFFFF
    holding_registers_data[3] = int(pid_output * 100) & 0xFFFF
    holding_registers_data[4] = int(capacity * 10)
    holding_registers_data[5] = int(flow * 100)

    # Update holding registers with new values
    set_register_value("holding_registers", 4, holding_registers_data)

    connection_count = get_connection_count()
    r.hset("CRAC", "connections", connection_count)

    # Enforce maximum allowed connections
    MAX_CONNECTIONS = 5
    if connection_count > MAX_CONNECTIONS:
        log.critical(
            f"Connection limit exceeded: {connection_count} active connections "
            f"(max allowed: {MAX_CONNECTIONS}). Shutting down application."
        )
        # Raise an exception and terminate the application
        raise SystemExit(
            f"Too many connections: {connection_count} (max allowed: {MAX_CONNECTIONS})"
        )


def get_register(register_type):
    """
    Get the Modbus register by type.
    """
    registers = {
        "coils": coils,
        "discrete_inputs": discrete_inputs,
        "holding_registers": holding_registers,
        "input_registers": input_registers,
    }
    return registers.get(register_type)


def get_register_value(register_type, address, count=1):
    """
    Get the value of a Modbus register.
    """
    register = get_register(register_type)
    if register:
        try:
            return register.getValues(address, count)
        except Exception as e:
            log.error(
                f"Error getting register value for {register_type} at address {address}: {e}",
                exc_info=True,
            )
            raise  # Re-raise the exception so the API can handle it.
    else:
        log.error(f"Invalid register type: {register_type}")
        raise ValueError(
            f"Invalid register type: {register_type}"
        )  # Raise an exception


def set_register_value(register_type, address, values):
    """
    Assign new values to registers.
    """
    register = get_register(register_type)
    if register:
        try:
            register.setValues(address, values)
        except Exception as e:
            log.error(
                f"Error setting register value for {register_type} at address {address}: {e}",
                exc_info=True,
            )
            raise  # Re-raise the exception so the API can handle it.
    else:
        log.error(f"Invalid register type: {register_type}")
        raise ValueError(
            f"Invalid register type: {register_type}"
        )  # Raise an exception
