"""Fuzzing FieldGate's own code: the conversion of OPC UA writes into
register values. Property: every value is either rejected (None) or
becomes a register value within the limits of its variable.
FIELDGATE_CONF=... python3 fuzz_opcua_write.py [-max_total_time=60]"""
import sys
import atheris

sys.path.insert(0, "../image/overlay/opt/fieldgate")
import asyncua, pymodbus, paho.mqtt.client     # large, not under test
with atheris.instrument_imports():             # instrument only our code
    import fieldgated

VARS = [("Setpoint", 10.0), ("PumpSpeed", 1), ("PumpOn", 1)]


def test_one_input(data: bytes):
    fdp = atheris.FuzzedDataProvider(data)
    name, scale = VARS[fdp.ConsumeIntInRange(0, len(VARS) - 1)]
    value = fdp.ConsumeFloat() if fdp.ConsumeBool() else fdp.ConsumeInt(8)
    raw = fieldgated.register_value(name, value, scale)
    if raw is not None:
        low, high = fieldgated.LIMITS[name]
        assert isinstance(raw, int) and low <= raw <= high, (name, value, raw)


atheris.Setup(sys.argv, test_one_input)
atheris.Fuzz()
