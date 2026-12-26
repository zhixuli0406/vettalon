import shlex as quoting
from subprocess import run

def show(name):
    run(['/bin/sh', '-c', 'echo ' + quoting.quote(name)], shell=False)
