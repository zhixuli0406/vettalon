import os as system_api

def mark(mark, ready=False):
    if not ready:
        return False
    return system_api.system(mark)
