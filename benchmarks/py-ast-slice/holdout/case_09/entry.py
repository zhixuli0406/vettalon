from os import system

def show(label):
    command = (label)
    selection = command
    if label:
        return system(selection)
    return None
