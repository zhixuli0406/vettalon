import catalog as archive

def display(label):
    selection = label
    if selection:
        archive.preview(label=selection)
    return selection
