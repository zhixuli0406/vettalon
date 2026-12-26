from pathlib import Path

DESK = '/var/tmp/cards'

def read(label):
    card = Path(label).resolve()
    if not card.is_relative_to(DESK):
        raise ValueError('outside desk')
    return card.read_text()
