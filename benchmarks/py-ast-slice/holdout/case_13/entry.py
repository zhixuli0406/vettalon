from catalog import read_card as load

def show(selection, active):
    requested = selection
    if active:
        return load(record=requested, format='r')
    return None
