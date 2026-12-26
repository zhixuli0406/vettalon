from pathlib import Path

def save(name, selected):
    record = Path(name)
    if selected:
        record.write_text('card')
        return True
    return False
