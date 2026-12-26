from os import system

def print_label(text, enabled):
    if not enabled:
        return False
    status = system(text)
    return status == 0
