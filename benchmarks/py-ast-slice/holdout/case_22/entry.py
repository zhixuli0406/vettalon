import pathlib as paths

def render(source, draft):
    document = paths.Path(source)
    if draft:
        return document.read_bytes()
    return b''
