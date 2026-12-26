from pathlib import Path

def inspect_11(request):
    return Path('tuning-leaf-11.txt').read_bytes()
