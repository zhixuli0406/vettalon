import pathlib as fs

def inspect_23(request):
    return fs.Path(request).open()
