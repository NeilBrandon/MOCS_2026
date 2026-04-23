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
from connection_tracker import get_connection_count  # noqa: F401 — installs patch on import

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
    di=discrete_inputs, co=coils, hr=holding_registers, ir=input_registers,
    zero_mode=True,
)
context = ModbusServerContext(slaves=slave_context, single=True)


def start_epms_server():
    """
    Start Modbus Server with retry mechanism.
    """
    identification = ModbusDeviceIdentification(
        info_name={
            "VendorName": "ControlCo",
            "ProductCode": "EPMS",
            "MajorMinorRevision": "v6.3",
            "ProductName": "GreatEPMS",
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


def update_epms(r):
    """
    Update Modbus registers with EPMS data.
    """
    log.info("Updating Modbus registers...")

    # Retrieve capacity_pct of CRAC units from Redis
    capacity_pct = r.hget("CRAC", "capacity_pct")
    if capacity_pct is not None:
        capacity_pct = float(capacity_pct)
    else:
        capacity_pct = 0.0

    capacity_pct = capacity_pct * 100

    it_load = mh.clamp(mh.noise(72, 6), 40.0, cfg.CAPACITY_KW)
    cool_overhead = mh.clamp(capacity_pct * 0.45 + mh.noise(2, 2), 10.0, 60.0)
    ups_output = it_load + cool_overhead + mh.noise(1.5, 0.5)
    pue = round(ups_output / it_load, 2)

    # Three-phase distribution (must sum ≈ it_load)
    ph_a = mh.clamp(mh.noise(it_load / 3, 3), 10.0, 60.0)
    ph_b = mh.clamp(mh.noise(it_load / 3, 4), 10.0, 60.0)
    ph_c = mh.clamp(it_load - ph_a - ph_b + mh.noise(0, 2), 10.0, 60.0)

    # Round values for better readability
    it_load_kw = round(it_load, 1)
    ups_output_kw = round(ups_output, 1)
    cool_kw = round(cool_overhead, 1)
    ph_a = round(ph_a, 1)
    ph_b = round(ph_b, 1)
    ph_c = round(ph_c, 1)

    power_factor = round(mh.noise(0.93, 0.02), 2)
    voltage_v = round(mh.noise(230, 1.2), 1)
    battery_pct = round(mh.clamp(mh.noise(97, 1), 80.0, 100.0), 1)
    load_pct = round(it_load / cfg.CAPACITY_KW * 100, 1)

    # Update Redis with current process data
    # process_data = {
    #    "active_units": active,
    # }

    # r.hset("BMS", mapping=process_data)

    # log.info(f"Capacity PCT: {capacity_pct}")
    # log.info(f"IT Load kW: {it_load_kw}")
    # log.info(f"Cooling Overhead kW: {cool_kw}")
    # log.info(f"UPS Output kW: {ups_output_kw}")
    # log.info(f"Power Factor: {power_factor}")
    # log.info(f"Voltage V: {voltage_v}")
    # log.info(f"Battery %: {battery_pct}")
    # log.info(f"PUE: {pue}")
    # log.info(f"Load %: {load_pct}")
    # log.info(f"Phase A kW: {ph_a}")
    # log.info(f"Phase B kW: {ph_b}")
    # log.info(f"Phase C kW: {ph_c}")

    # Scale for better resolution
    holding_registers_data[1] = int(it_load_kw * 10)
    holding_registers_data[2] = int(cool_kw * 10)
    holding_registers_data[3] = int(ups_output_kw * 10)
    holding_registers_data[4] = int(power_factor * 100)
    holding_registers_data[5] = int(voltage_v * 10)
    holding_registers_data[6] = int(battery_pct * 10)
    holding_registers_data[7] = int(pue * 100)
    holding_registers_data[8] = int(load_pct * 10)
    holding_registers_data[9] = int(ph_a * 10)
    holding_registers_data[10] = int(ph_b * 10)
    holding_registers_data[11] = int(ph_c * 10)

    # Update holding registers with new values
    set_register_value("holding_registers", 0, holding_registers_data)

    r.hset("EPMS", "connections", get_connection_count())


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
