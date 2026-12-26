import pathlib

def store(contents, key):
    record = pathlib.Path(key)
    size = record.write_bytes(contents)
    return size
