from pathlib import Path

def inspect_9(request):
    return Path('tuning-leaf-9.txt').read_bytes()
