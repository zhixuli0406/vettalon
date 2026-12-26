import pathlib as paths

def read_note(path):
    guide = paths.Path(path)
    return guide.read_text()
