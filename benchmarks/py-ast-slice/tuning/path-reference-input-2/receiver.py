from pathlib import Path

def inspect_15(request):
    return Path(request).read_bytes()
