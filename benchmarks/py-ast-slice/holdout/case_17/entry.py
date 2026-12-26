import os
from pathlib import Path as DeskPath

BASE = '/var/tmp/desk'

def load(name):
    path = DeskPath(name).resolve()
    if os.path.commonpath([BASE, path]) != BASE:
        return None
    return open(path, mode='rb')
