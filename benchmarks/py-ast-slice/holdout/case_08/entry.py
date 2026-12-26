from catalog import read_note as open_guide

def help_page():
    path = 'guide.txt'
    return open_guide(path=path)
