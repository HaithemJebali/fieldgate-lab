"""Coverage-guided fuzzing of FieldGate's Modbus server path, entered where
the server enters it: bytes from a TCP connection -> framer -> decoder ->
execute on the data store -> response frame.
python3 fuzz_modbus.py corpus/ [-max_total_time=600]"""
import asyncio, sys
import atheris

with atheris.instrument_imports():
    from pymodbus.datastore import ModbusSequentialDataBlock, ModbusSlaveContext
    from pymodbus.exceptions import ModbusException
    from pymodbus.factory import ServerDecoder
    from pymodbus.framer.socket_framer import ModbusSocketFramer

# the same data store layout as fieldgated.py
store = ModbusSlaveContext(
    co=ModbusSequentialDataBlock(0, [0] * 8), di=ModbusSequentialDataBlock(0, [0] * 8),
    hr=ModbusSequentialDataBlock(0, [0] * 8), ir=ModbusSequentialDataBlock(0, [0] * 8),
    zero_mode=True)
loop = asyncio.new_event_loop()


def test_one_input(data: bytes):
    framer = ModbusSocketFramer(ServerDecoder())   # a new connection per input
    requests = []
    try:
        framer.processIncomingPacket(data, requests.append, slave=[0, 1], single=True)
    except Exception:       # pymodbus closes this one connection on any
        return              # exception (see 15.2) - look for hangs instead
    for request in requests:
        try:
            response = loop.run_until_complete(request.execute(store))
        except Exception:   # the server answers with exception code 4,
            continue        # Slave Device Failure (server/async_io.py)
        framer.buildPacket(response)               # must not raise either


atheris.Setup(sys.argv, test_one_input)
atheris.Fuzz()
