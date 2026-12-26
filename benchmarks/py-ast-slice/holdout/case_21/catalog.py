import subprocess

def launch(argv, enabled=True):
    if enabled:
        result = subprocess.Popen(argv, shell=False)
        return result
    return None
