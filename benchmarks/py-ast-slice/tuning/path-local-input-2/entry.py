from pathlib import Path

def inspect_13(request):
    return Path(request).read_bytes()
