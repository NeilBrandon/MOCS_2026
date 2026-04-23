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


def start_bms_server():
    """
    Start Modbus Server with retry mechanism.
    """
    identification = ModbusDeviceIdentification(
        info_name={
            "VendorName": "ControlCo",
            "ProductCode": "BMS",
            "MajorMinorRevision": "v1.0",
            "ProductName": "Really Good BMS",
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


def update_bms(r):
    """
    Update Modbus registers with BMS data.
    """
    log.info("Updating Modbus registers...")

    # Read the inputs to determine how many CRAC units are online
    setpoint = get_register_value("holding_registers", 6, 1)
    warn_temp = get_register_value("holding_registers", 7, 1)
    crit_temp = get_register_value("holding_registers", 8, 1)

    if setpoint[0] == 0:
        setpoint = 21.0
        holding_registers_data[6] = int(setpoint)
    else:
        setpoint = setpoint[0]

    if warn_temp[0] == 0:
        warn_temp = 24.0
        holding_registers_data[7] = int(warn_temp)
    else:
        warn_temp = warn_temp[0]

    if crit_temp[0] == 0:
        crit_temp = 26.0
        holding_registers_data[8] = int(crit_temp)
    else:
        crit_temp = crit_temp[0]

    # Retrieve active CRAC units from Redis
    active_crac_units = r.hget("CRAC", "active_units")
    if active_crac_units is not None:
        active_crac_units = int(active_crac_units)
    else:
        active_crac_units = 0

    cooling_effect = active_crac_units * 1.5
    base_inlet = mh.noise(setpoint + (3 - cooling_effect) * 1.2, spread=0.4)
    inlet = mh.clamp(base_inlet, lo=17.0, hi=35.0)
    outlet = mh.clamp(inlet + mh.noise(5.5, spread=0.8), lo=inlet + 3, hi=40.0)
    humidity = round(mh.clamp(mh.noise(44, 4), 30, 70), 1)
    pressure = round(mh.noise(101.3, 0.2), 1)
    delta = round(outlet - inlet, 1)

    # Update Redis with current process data
    process_data = {
        "inlet_temp": inlet,
        "setpoint": setpoint,
        "warn_temp": warn_temp,
        "crit_temp": crit_temp,
    }

    r.hset("BMS", mapping=process_data)

    # log.info(f"Active CRACs: {active_crac_units}")
    # log.info(f"Cooling Effect: {cooling_effect}")
    # log.info(f"Base inlet: {base_inlet}")
    # log.info(f"Inlet temperature: {inlet}")
    # log.info(f"Outlet temperature: {outlet}")
    # log.info(f"Humidity: {humidity}")
    # log.info(f"Pressure: {pressure}")
    # log.info(f"Delta: {delta}")

    # HR[1] BMS     Inlet Temperature (0-100C)
    # HR[2] BMS     Outlet Temperature (0-100C)
    # HR[3] BMS     Humidity
    # HR[4] BMS     Pressure
    # HR[5] BMS     Delta
    # HR[6] BMS     Setpoint
    # HR[7] BMS     Warn Temp
    # HR[8] BMS     Critical Temp
    holding_registers_data[1] = int(inlet * 10)
    holding_registers_data[2] = int(outlet * 10)
    holding_registers_data[3] = int(humidity * 10)
    holding_registers_data[4] = int(pressure * 10)
    holding_registers_data[5] = int(delta * 10)

    # Update holding registers with new values
    set_register_value("holding_registers", 0, holding_registers_data)

    r.hset("BMS", "connections", get_connection_count())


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
