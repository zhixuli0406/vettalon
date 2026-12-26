import catalog

def show(label, ready):
    if not ready:
        return None
    return catalog.launch(command=label)
