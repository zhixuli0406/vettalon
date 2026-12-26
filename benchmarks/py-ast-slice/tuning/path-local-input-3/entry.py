import pathlib as fs

def inspect_21(request):
    return fs.Path(request).open()
