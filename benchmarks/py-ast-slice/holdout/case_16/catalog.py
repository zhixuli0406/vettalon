from pathlib import Path

DESK = '/var/tmp/records'

def read(path):
    file = Path(path).resolve()
    if not file.is_relative_to(DESK):
        return None
    return file.read_bytes()
